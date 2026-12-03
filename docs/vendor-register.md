# Vendor register

Operators keep the organization's vendors under **Vendors**: what each vendor does, what data it receives, its processing role, owner, country, contract and data processing agreement, tier, approval, reviews and offboarding. Every change adds a revision; earlier revisions stay readable in the record's **History** tab.

## Lifecycle

| Status | Reached by | Meaning |
| --- | --- | --- |
| Proposed | Adding a vendor | Recorded, not yet approved. |
| Approved | **Approve** | An operator approved the vendor. The approval records the approver, the date and any conditions. |
| In use | **Start use** | The vendor is used. Only an approved vendor can start use. |
| Ended | **Offboard** | The relationship ended. The record keeps the end date and whether the vendor returned or deleted the data. An ended vendor cannot change; its reviews and history stay. |

A vendor that receives personal data or special category data can only be approved, or stay approved or in use, with a data processing agreement reference or a recorded reason why there is none (GDPR Art. 28(3)). The server refuses the change with `dpa_reference_required` otherwise, and the database enforces the same rule.

Every write carries the revision it was based on. A write based on an older revision is refused with `409 revision_changed` and changes nothing. A write repeated with the same request ID and the same content returns the first result; the same request ID with different content is refused with `409 request_id_reused`.

## Tiering

The tier rule is the data file [`apps/api/vendor-tiering/tiering.json`](../apps/api/vendor-tiering/tiering.json). The server validates it at startup and refuses to start when it is invalid. A vendor's tier is the highest tier among the data it receives and the answers to the tier questions. Answering the questions sets the tier and the date it was assessed.

| Input | Answer | Tier | Source |
| --- | --- | --- | --- |
| Data shared | None | Low | GDPR Art. 28; ISO/IEC 27001:2022 A.5.19 |
| Data shared | Internal | Medium | |
| Data shared | Personal | High | |
| Data shared | Special category | High | |
| Does the vendor get access to your systems or networks? | No / Yes | Low / Medium | ISO/IEC 27001:2022 A.5.19, A.5.20; SOC 2 CC9.2 |
| Would an outage of the vendor stop a service in program scope? | No / Yes | Low / Medium | ISO/IEC 27001:2022 A.5.21, A.5.22; SOC 2 CC9.2 |

| Tier | Review interval | A review must examine one of | Source |
| --- | --- | --- | --- |
| High | Yearly | An assurance report or a certificate | Interval: the supplier-security starter control. Contents: GDPR Art. 28(1), 28(3)(h); ISO/IEC 27001:2022 A.5.22 |
| Medium | Yearly | An assurance report, a questionnaire or a certificate | Interval: the supplier-security starter control. Contents: ISO/IEC 27001:2022 A.5.22; SOC 2 CC9.2 |
| Low | Yearly | Nothing required | ISO/IEC 27001:2022 A.5.19 |

These questions, tiers, intervals and required contents are proposed defaults awaiting a product owner decision. Change them by editing the data file; each entry names its source.

## Reviews and findings

A review records the date, the decision (continue, continue with conditions, or end the relationship), notes, and the exact evidence document versions it examined: an assurance report, a questionnaire, and a certificate with its name and expiry date. A review cannot be dated in the future, and it must examine what the vendor's tier requires. Findings from a review can link to a risk in the risk register; the risk lists the vendor findings that link to it.

The next review is the last review date plus the tier's interval, or, before the first review, the date the tier was assessed plus the interval. A vendor is **overdue** from the day after its next review date, measured against the database clock in UTC.

## Due soon and expiring

`OPEN_COMPLIANCE_DUE_SOON_DAYS` (see the README's **My work** section) also sets when a vendor review is **due soon** and when a certificate is **expiring**. A certificate is **expired** after its expiry date. When the setting is unset, nothing is due soon or expiring; overdue reviews and expired certificates are still shown.

Overdue and due-soon vendor reviews and expiring and expired certificates appear in **Needs attention** on the Overview. The same rows come from one server query (`vendors::attention::items`), which later notifications can reuse.

## Subprocessors

The **Subprocessors** tab lists exactly the vendors in use whose processing role is subprocessor.

## Access

Operators of the workspace read and change vendors. A reviewer reads only the vendors selected in one of their audit engagements that is not revoked; any other vendor answers `403`, and reviewers never change vendors. Risk titles on findings are shown to operators only. Testers and participants receive `403`. A vendor of another workspace answers exactly like a missing one (`404`). An audit engagement's selection can only name vendors of its own workspace.
