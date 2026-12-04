# Framework packs

A framework pack is a versioned list of requirements. An operator activates a pack in a workspace, maps controls to its requirements, and the Frameworks view shows each requirement with its mapped controls or a plain `No control` state. The view shows counts per state and never a percentage or a single score.

## Shipped packs

The packs in [`apps/api/framework-packs/`](../apps/api/framework-packs) are data, validated when the API loads them:

| File | Framework | Edition | Content |
| --- | --- | --- | --- |
| `aicpa-soc2-security-2017.json` | SOC 2 Security (Common Criteria) | 2017 | Sections CC1 to CC9 and criteria CC1.1 to CC9.2 |
| `iso-iec-27001-2022.json` | ISO/IEC 27001 | 2022 | Clauses 4 to 10 and the 93 Annex A controls A.5.1 to A.8.34 |
| `eu-gdpr-2016-679.json` | GDPR | 2016-679 | Articles on principles, data subject rights, controller and processor duties, and transfers, grouped into project sections |

Packs carry identifiers and short titles written for this project only. They do not reproduce requirement text, criteria wording or control descriptions, which belong to their publishers. Every pack says so in its source note; consult the official source for the wording.

## File format (version 1)

```json
{
  "formatVersion": 1,
  "framework": "internal-ops",
  "name": "Internal operations",
  "edition": "2026",
  "sourceNote": "Where the identifiers come from.",
  "licenceNote": "Who owns the source and what this pack contains.",
  "legacyFramework": "iso27001",
  "requirements": [
    { "identifier": "OPS", "title": "Operations" },
    { "identifier": "OPS-1", "title": "Backups are tested", "parent": "OPS", "description": "Optional, guidance-free." }
  ]
}
```

- `framework` and `edition`: lowercase letters, digits and `.` `_` `-`; at most 64 and 32 characters. Together with the origin (shipped or custom) they identify the pack in a workspace.
- `name`: at most 160 characters. `sourceNote` and `licenceNote`: required, at most 2,000 characters.
- `legacyFramework` (shipped packs only): the free-text citation framework (`soc2` or `iso27001`) whose citations the pack resolves. Imports drop it.
- `requirements`: at least one. `identifier`: letters, digits and `.` `_` `-`, at most 64 characters, unique in the pack. `title`: not empty, at most 160 characters. `parent`: the identifier of another requirement. `description`: optional, at most 2,000 characters.

Validation rejects the whole pack and names each problem with its identifier and its position: the 1-based requirement position for JSON, the file line for CSV. Problems include a duplicate identifier, a missing parent, a parent cycle, an empty title and a malformed CSV row.

A requirement that is the parent of another is a section. Sections group requirements, are not counted and cannot be mapped; every other requirement is either `No control` or `Mapped`. The framework list and the framework header show the same requirement count.

## Custom packs

An operator imports a pack file or a CSV from the Frameworks view. A CSV has the columns `identifier,title,parent` (a header row is optional, `parent` may be empty, fields may be quoted); the framework identifier, name, edition and notes are entered beside it.

- `Check file` validates without storing and lists the problems by line. Nothing is imported while any problem remains.
- Importing records the pack and activates it. Importing the same content again changes nothing. Different content under the same framework and edition is refused; updates between editions are not supported yet.
- Custom packs are labelled `Custom` in the list, the gap view and the API (`origin: custom`) and are never presented as an official edition.

## Activation and mappings

- Activation is recorded per workspace with who and when; the newest entry is the current state. Shipped packs are copied into the workspace on first activation.
- A mapping links a control to a requirement and records the control revision current at the time, who mapped it and when. Mapping the same control again returns the existing mapping.
- Deactivating a pack keeps its mappings and history; reactivating shows them again.
- Existing free-text framework citations on controls are left as recorded. The gap view lists citations not yet mapped to the pack as `Unmapped citations`, with the matching requirement when there is one.

## Required policies

- Each shipped pack file carries a `requiredPolicies` list: the policies that framework asks for, each with its `need`, the pack requirements it answers and the `starterControl` (a starter library entry) a policy is linked through. The list is shipped data, taken from the audited research of 4 December 2026; it does not change a pack's content digest. An imported pack lists no required policies: importing a shipped pack file ignores its list, as it ignores `legacyFramework`. A shipped list with any problem (an unknown `need`, a missing or extra field, an unknown requirement or starter control, or a policy or starter control named twice) is dropped and logged at startup; its pack is still served.

  | Framework | Policies | Need |
  | --- | --- | --- |
  | ISO/IEC 27001:2022 | Information security; risk management | `required`: the standard demands them |
  | ISO/IEC 27001:2022 | Acceptable use; access control; backup; incident response | `required_when_applicable`: required while the Annex A control is applicable |
  | SOC 2 | Information security; risk management; access control; change management; logging and monitoring; business continuity; incident response; supplier security | `expected_by_auditors`: the criteria name no policy; at least two audit firms' public guidance lists it |
  | GDPR | Data protection | `required_when_proportionate`: Art. 24(2) |

- The Required policies list has one row for each listed policy of an active shipped pack. A policy two packs list (for example information security, in SOC 2 and ISO/IEC 27001) is one row with each pack's need. A row shows, for each pack that still has a need on it, the requirements that pack's list gives the policy.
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
