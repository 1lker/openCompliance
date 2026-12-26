//! The first text of each SOC 2 document, written from recorded facts only. What the workspace has
//! not recorded, and every conclusion that is management's to make, is a marked gap
//! (`[Missing: …]`): the document cannot be approved while one is left. The wording is our own.

use chrono::NaiveDate;
use open_compliance_core::validation::text;

use super::{
    Details, DocumentKind, MissingDetail, ReportType,
    records::{LIST_MAX, Records, ScopeEntry, Window},
};
use crate::control_register::program_profile::DataKind;

/// How a gap opens. It ends at the next `]`, or at the end of the text when that was deleted.
const GAP_OPEN: &str = "[Missing: ";
/// Most characters one list of a section takes, so a drafted section stays shorter than what a save
/// accepts (`SECTION_MAX`): no section has more than two lists.
const LIST_CHARS_MAX: usize = 15_000;

// The gaps a missing detail leaves in the text.
const COMPANY_NAME: &str = "the company's name";
const AUDITOR_FIRM: &str = "the audit firm";
const REPORT_DATE: &str = "the report's date";
const PERIOD_FROM: &str = "the period's first day";
const PERIOD_THROUGH: &str = "the period's last day";
const BRIDGE_FROM: &str = "the first day after the period";
const BRIDGE_THROUGH: &str = "the last day this letter covers";

/// Each detail with the gaps its absence leaves in the text.
const DETAIL_GAPS: [(MissingDetail, &str); 8] = [
    (MissingDetail::CompanyName, COMPANY_NAME),
    (MissingDetail::AuditorFirm, AUDITOR_FIRM),
    (MissingDetail::PeriodFrom, PERIOD_FROM),
    (MissingDetail::PeriodThrough, PERIOD_THROUGH),
    (MissingDetail::PeriodThrough, BRIDGE_FROM),
    (MissingDetail::BridgeThrough, BRIDGE_THROUGH),
    (MissingDetail::AsOf, REPORT_DATE),
    (MissingDetail::ReportDate, REPORT_DATE),
];

/// The sections of a document, in reading order: the stored key and the heading it carries.
pub(super) fn sections(
    kind: DocumentKind,
    report_type: ReportType,
) -> Vec<(&'static str, &'static str)> {
    match kind {
        DocumentKind::SystemDescription => {
            let mut sections = vec![
                ("services", "Company and services"),
                ("commitments", "Service commitments and system requirements"),
                ("infrastructure", "Infrastructure and software"),
                ("people", "People"),
                ("procedures", "Policies and procedures"),
                ("data", "Data"),
                ("boundaries", "Boundaries of the system"),
                ("incidents", "Incidents"),
                ("criteria", "Trust services categories and controls"),
                (
                    "customer_controls",
                    "Controls customers are expected to run",
                ),
                ("subservice", "Providers the system relies on"),
                ("not_relevant", "Criteria that do not apply"),
            ];
            // Only a report over a period describes what changed during it.
            if report_type == ReportType::Type2 {
                sections.push(("changes", "Changes during the period"));
            }
            sections
        }
        DocumentKind::ManagementAssertion => vec![
            ("subject", "What this assertion covers"),
            ("responsibilities", "Management's responsibilities"),
            ("criteria", "Criteria"),
            ("subservice", "Providers the system relies on"),
            ("conclusions", "Management's conclusions"),
        ],
        DocumentKind::BridgeLetter => vec![
            ("report", "The most recent report"),
            ("window", "The time this letter covers"),
            ("changes", "Changes since the report"),
            ("next_report", "The next report"),
            ("limits", "What this letter is"),
        ],
    }
}

/// The gaps left in a text, without their brackets, in reading order.
pub(super) fn gaps(body: &str) -> Vec<String> {
    body.split(GAP_OPEN.trim_end())
        .skip(1)
        .map(|rest| {
            let gap = rest.split(']').next().unwrap_or(rest);
            gap.split_whitespace().collect::<Vec<_>>().join(" ")
        })
        .collect()
}

/// Whether filling one of the `missing` details also closes this gap.
pub(super) fn is_detail_gap(gap: &str, missing: &[MissingDetail]) -> bool {
    DETAIL_GAPS
        .iter()
        .any(|(detail, text)| *text == gap && missing.contains(detail))
}

fn gap(what: impl AsRef<str>) -> String {
    // A recorded name with a bracket would end the gap early.
    format!(
        "{GAP_OPEN}{}]",
        what.as_ref().replace('[', "(").replace(']', ")")
    )
}

pub(super) fn day(date: NaiveDate) -> String {
    date.format("%-d %B %Y").to_string()
}

fn or_gap(value: Option<&str>, what: &str) -> String {
    value.map_or_else(|| gap(what), str::to_owned)
}

fn day_or_gap(date: Option<NaiveDate>, what: &str) -> String {
    date.map_or_else(|| gap(what), day)
}

/// A recorded text on one line, so it stays one item of its list.
fn line(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn named(name: &str, description: &str) -> String {
    let (name, description) = (line(name), line(description));
    if description.is_empty() {
        format!("- {name}")
    } else {
        format!("- {name}: {description}")
    }
}

/// As many of `items` as one list names: at most `LIST_MAX`, and `LIST_CHARS_MAX` characters.
fn fitting(items: &[String]) -> &[String] {
    let mut characters = 0;
    let fits = items
        .iter()
        .take(LIST_MAX)
        .take_while(|item| {
            characters += item.chars().count() + 2;
            characters <= LIST_CHARS_MAX
        })
        .count();
    &items[..fits]
}

/// `intro` over its items, or nothing when no item is recorded. A list longer than a draft names
/// is cut and says so in a gap, because a document that silently drops records would be incomplete.
fn list(intro: &str, items: Vec<String>) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    let named = fitting(&items);
    let mut text = format!("{intro}\n{}", named.join("\n"));
    if named.len() < items.len() {
        text.push('\n');
        text.push_str(&gap(format!(
            "this list stops at {} records, add the rest",
            named.len()
        )));
    }
    Some(text)
}

fn join(parts: impl IntoIterator<Item = Option<String>>) -> String {
    parts.into_iter().flatten().collect::<Vec<_>>().join("\n\n")
}

/// "for the period 1 October 2026 to 30 September 2027" or "as of 1 October 2026".
fn covered(report_type: ReportType, details: &Details) -> String {
    match report_type {
        ReportType::Type1 => format!("as of {}", day_or_gap(details.as_of, REPORT_DATE)),
        ReportType::Type2 => format!(
            "for the period {} to {}",
            day_or_gap(details.period_from, PERIOD_FROM),
            day_or_gap(details.period_through, PERIOD_THROUGH)
        ),
    }
}

fn subservice(records: &Records) -> String {
    // The read stops after `LIST_MAX`, those in use first.
    let is_cut = records.vendors.len() > LIST_MAX;
    let vendors = &records.vendors[..records.vendors.len().min(LIST_MAX)];
    let providers = list(
        "The company uses these providers:",
        vendors
            .iter()
            .filter(|vendor| vendor.in_use)
            .map(|vendor| {
                let provider = named(&vendor.name, &vendor.service);
                match &vendor.country {
                    Some(country) => format!("{provider} ({})", line(country)),
                    None => provider,
                }
            })
            .collect(),
    );
    let unused: Vec<String> = vendors
        .iter()
        .filter(|vendor| !vendor.in_use)
        .map(|vendor| line(&vendor.name))
        .collect();
    join([
        Some(providers.unwrap_or_else(|| {
            gap(
                "the providers the system relies on, or that there are none. No provider in use \
                 that processes data is recorded",
            )
        })),
        (!unused.is_empty()).then(|| {
            gap(format!(
                "whether the system relies on these providers. The audit names them, but they are \
                 not recorded as in use: {}{}",
                fitting(&unused).join(", "),
                if fitting(&unused).len() < unused.len() {
                    " and others"
                } else {
                    ""
                }
            ))
        }),
        is_cut.then(|| {
            gap(format!(
                "the providers after the first {LIST_MAX}, this draft stops there"
            ))
        }),
        Some(gap(
            "for each provider the system relies on, whether its controls are included or left \
             out, and which controls the company expects it to run",
        )),
    ])
}

fn categories(records: &Records) -> String {
    list(
        "The trust services categories covered are:",
        records
            .categories
            .iter()
            .map(|name| format!("- {}", line(name)))
            .collect(),
    )
    .unwrap_or_else(|| gap("the trust services categories the report covers"))
}

/// The text the records give for section `key` now.
pub(super) fn body(
    kind: DocumentKind,
    report_type: ReportType,
    key: &str,
    details: &Details,
    records: &Records,
    window: Option<Window>,
) -> String {
    let company = or_gap(details.company_name.as_deref(), COMPANY_NAME);
    match (kind, key) {
        (DocumentKind::SystemDescription, "services") => join([
            Some(format!(
                "This description covers the system {company} uses to provide its services, {}.",
                covered(report_type, details)
            )),
            records
                .website
                .as_deref()
                .map(|website| format!("Website: {website}")),
            list("Legal entities in scope:", scope_of(&records.entities)),
            Some(gap(
                "the services the company provides, who uses them and how",
            )),
        ]),
        (DocumentKind::SystemDescription, "commitments") => join([
            list(
                "The company has published these commitments:",
                records
                    .commitments
                    .iter()
                    .map(|(title, description)| named(title, description))
                    .collect(),
            ),
            Some(gap(
                "the main commitments made to customers in contracts and service terms, and the \
                 system requirements that follow from them",
            )),
        ]),
        (DocumentKind::SystemDescription, "infrastructure") => join([
            Some(
                list(
                    "Systems and environments in scope:",
                    scope_of(&records.systems),
                )
                .unwrap_or_else(|| gap("the systems and environments in scope")),
            ),
            (!records.connected.is_empty()).then(|| {
                gap(format!(
                    "which of the systems connected to this workspace are part of the described \
                     system: {}",
                    records.connected.join(", ")
                ))
            }),
        ]),
        (DocumentKind::SystemDescription, "people") => {
            let (held, open): (Vec<_>, Vec<_>) =
                records.responsibilities.iter().partition(|role| role.held);
            let names = |roles: &[&super::records::Responsibility]| {
                roles
                    .iter()
                    .map(|role| line(&role.name))
                    .collect::<Vec<_>>()
            };
            join([
                list(
                    "These responsibilities are assigned to named people:",
                    names(&held)
                        .into_iter()
                        .map(|name| format!("- {name}"))
                        .collect(),
                ),
                (!open.is_empty())
                    .then(|| gap(format!("who answers for {}", names(&open).join(", ")))),
                Some(gap(
                    "how the teams that build, run and support the system are organised",
                )),
            ])
        }
        (DocumentKind::SystemDescription, "procedures") => list(
            &records.policies_on.map_or_else(
                || "These policies are published and in force:".to_owned(),
                |date| format!("These policies were in force on {}:", day(date)),
            ),
            records
                .policies
                .iter()
                .map(|title| format!("- {}", line(title)))
                .collect(),
        )
        .unwrap_or_else(|| {
            gap("the policies and procedures that govern the system. No policy in force is recorded")
        }),
        (DocumentKind::SystemDescription, "data") => join([
            list(
                "The company has recorded that it holds:",
                records
                    .data_kinds
                    .iter()
                    .map(|kind| {
                        match kind {
                            DataKind::Personal => "- Personal data",
                            DataKind::CardPayments => "- Payment card data",
                            DataKind::Health => "- Health data",
                        }
                        .to_owned()
                    })
                    .collect(),
            ),
            Some(gap(
                "the data the system takes in, stores and sends, and how it is classified",
            )),
        ]),
        (DocumentKind::SystemDescription, "boundaries") => gap(
            "what this description leaves out, such as products, offices or systems outside the \
             audit",
        ),
        (DocumentKind::SystemDescription, "incidents") => incidents(records, window),
        (DocumentKind::SystemDescription, "criteria") => join([
            Some(categories(records)),
            Some(
                list(
                    "The company relates these controls to the criteria:",
                    records
                        .controls
                        .iter()
                        .map(|control| match control.code.as_deref() {
                            Some(code) => format!("- {} {}", line(code), line(&control.title)),
                            None => format!("- {}", line(&control.title)),
                        })
                        .collect(),
                )
                .unwrap_or_else(|| gap("the controls that address the criteria")),
            ),
        ]),
        (DocumentKind::SystemDescription, "customer_controls") => gap(
            "the controls customers must run themselves for the company's controls to work, such \
             as removing their own leavers' accounts",
        ),
        (DocumentKind::SystemDescription | DocumentKind::ManagementAssertion, "subservice") => {
            subservice(records)
        }
        (DocumentKind::SystemDescription, "not_relevant") => list(
            "These criteria do not apply to the system:",
            records
                .not_applicable
                .iter()
                .map(|criterion| {
                    format!(
                        "- {} {}: {}",
                        line(&criterion.identifier),
                        line(&criterion.title),
                        line(criterion.reason.as_deref().unwrap_or_default())
                    )
                })
                .collect(),
        )
        .unwrap_or_else(|| {
            gap("any criterion that does not apply to the system and why, or that all apply")
        }),
        (DocumentKind::SystemDescription, "changes") => changes(records),
        (DocumentKind::ManagementAssertion, "subject") => format!(
            "This assertion is about the description of the system {company} uses to provide its \
             services, {}, and about the controls it describes.",
            covered(report_type, details)
        ),
        (DocumentKind::ManagementAssertion, "responsibilities") => {
            "Management is responsible for the description of the system, for the commitments made \
             to customers and the system requirements that follow from them, for identifying the \
             risks to meeting them, and for the controls that address those risks. The auditor's \
             opinion is separate from this assertion and belongs to the auditor."
                .to_owned()
        }
        (DocumentKind::ManagementAssertion, "criteria") => join([
            Some(categories(records)),
            Some(gap(
                "the criteria management used to judge the description and the controls, with \
                 their editions",
            )),
        ]),
        (DocumentKind::ManagementAssertion, "conclusions") => {
            let when = match report_type {
                ReportType::Type1 => "on the report's date",
                ReportType::Type2 => "during the period",
            };
            join([
                Some(gap(format!(
                    "management's own conclusion on whether the description shows the system as \
                     it was designed and in place {when}"
                ))),
                Some(gap(format!(
                    "management's own conclusion on the design of the controls {when}"
                ))),
                (report_type == ReportType::Type2).then(|| {
                    gap(
                        "management's own conclusion on how the controls operated during the \
                         period, with any exceptions",
                    )
                }),
            ])
        }
        (DocumentKind::BridgeLetter, "report") => format!(
            "The most recent SOC 2 Type 2 report on the system of {company} was issued by {}. It \
             is dated {} and covers the period {} to {}.",
            or_gap(details.auditor_firm.as_deref(), AUDITOR_FIRM),
            day_or_gap(details.report_date, REPORT_DATE),
            day_or_gap(details.period_from, PERIOD_FROM),
            day_or_gap(details.period_through, PERIOD_THROUGH),
        ),
        (DocumentKind::BridgeLetter, "window") => format!(
            "This letter covers the time after that period, from {} to {}.",
            day_or_gap(
                details.period_through.and_then(|date| date.succ_opt()),
                BRIDGE_FROM
            ),
            day_or_gap(details.bridge_through, BRIDGE_THROUGH),
        ),
        (DocumentKind::BridgeLetter, "changes") => bridge_changes(records, window),
        (DocumentKind::BridgeLetter, "next_report") => match records.next_period {
            Some((from, through)) => format!(
                "The next audit period runs from {} to {}.",
                day(from),
                day(through)
            ),
            None => gap("the next audit period and when its report is expected"),
        },
        (DocumentKind::BridgeLetter, "limits") => {
            "This letter is management's own statement. It is not part of the report and does not \
             replace it. The opinion in the report is the auditor's and covers only the report's \
             own period."
                .to_owned()
        }
        _ => gap("the text of this section"),
    }
}

fn scope_of(entries: &[ScopeEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| named(&entry.name, &entry.description))
        .collect()
}

fn incidents(records: &Records, window: Option<Window>) -> String {
    let Some(window) = window else {
        return gap("the incidents to disclose, or that there were none");
    };
    let recorded = match records.incidents {
        0 => "No incident is recorded".to_owned(),
        1 => "1 incident is recorded".to_owned(),
        many => format!("{many} incidents are recorded"),
    };
    // Which one matters to a reader is management's to say, and who approves this text may not
    // read the incident register: the draft gives the number only.
    gap(format!(
        "the incidents to disclose with their effect, or that there were none. {recorded} from {} \
         to {}",
        day(window.from),
        day(window.through)
    ))
}

fn scope_changes(records: &Records) -> Vec<String> {
    records
        .scope_changes
        .iter()
        .map(|change| {
            format!(
                "- {} {} on {}",
                line(&change.name),
                if change.entered {
                    "came into scope"
                } else {
                    "left the scope"
                },
                day(change.on_day)
            )
        })
        .collect()
}

fn changes(records: &Records) -> String {
    join([
        list("Changes recorded to the scope:", scope_changes(records)),
        Some(gap(
            "the significant changes to the system and its controls during the period, or that \
             there were none",
        )),
    ])
}

/// What was recorded since the report stays inside the gap: a letter goes to customers, so
/// management decides what it says.
fn bridge_changes(records: &Records, window: Option<Window>) -> String {
    const STATEMENT: &str = "management's own statement on whether the system or its controls \
        changed in a way that matters to the report";
    if window.is_none() {
        return gap(STATEMENT);
    }
    let count = |number: usize, one: &str, many: &str| {
        if number > LIST_MAX {
            return format!("more than {LIST_MAX} {many}");
        }
        format!("{number} {}", if number == 1 { one } else { many })
    };
    gap(format!(
        "{STATEMENT}. Recorded in the workspace for this time: {}, {} and {}",
        count(records.scope_changes.len(), "scope change", "scope changes"),
        count(
            usize::try_from(records.vendor_changes).unwrap_or_default(),
            "vendor started or ended",
            "vendors started or ended"
        ),
        count(
            usize::try_from(records.incidents).unwrap_or_default(),
            "incident",
            "incidents"
        ),
    ))
}

/// The title a new document starts with.
pub(super) fn title(kind: DocumentKind, details: &Details) -> String {
    let name = match kind {
        DocumentKind::SystemDescription => "System description",
        DocumentKind::ManagementAssertion => "Management assertion",
        DocumentKind::BridgeLetter => "Bridge letter",
    };
    details
        .company_name
        .as_deref()
        .map(|company| format!("{name}, {company}"))
        .and_then(|title| text(&title, crate::limits::TITLE_MAX).ok())
        .unwrap_or_else(|| name.to_owned())
}
