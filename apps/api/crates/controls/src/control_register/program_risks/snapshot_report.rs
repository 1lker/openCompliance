//! A frozen risk assessment snapshot as a report people read: PDF or Word. It says only what the
//! snapshot holds, so a report made years later reads the same as one made on the day.

use chrono::NaiveDate;

use super::{
    RiskLevel, RiskTreatment, RiskTreatmentStrategy,
    acceptances::{RiskAcceptance, RiskAcceptanceState},
    method::{RiskAssessmentMethod, RiskScaleCriteria},
    snapshots::{FrozenRiskEntry, FrozenScopeKind, FrozenTreatmentItem, RiskAssessmentSnapshot},
    treatment_items::RiskTreatmentItemStatus,
};
use crate::document_files::{Block, Document, day, instant, person_name, words::ENGLISH};

const SCOPE_NOTE: &str = "The risks that were open when this copy was frozen. Later changes to the \
    register are not in it. The audit opinion or certification decision belongs to the independent \
    auditor or certification body.";
const RATING_NOTE: &str = "A rating is the higher of likelihood and impact. The figures beside it \
    are likelihood × impact, each from 1 to 5.";
const NOT_ASSESSED: &str = "Not assessed";
const NO_REVIEW_DATE: &str = "No review date";

/// The report of `snapshot`.
pub(super) fn document(snapshot: &RiskAssessmentSnapshot) -> Document {
    let header = &snapshot.header;
    let risks = &snapshot.risks;
    let mut blocks = vec![
        Block::Note("Risk assessment report".to_owned()),
        field("Frozen on", instant(header.captured_at)),
        field("Frozen by", person_name(&header.captured_by)),
    ];
    if let Some(notes) = &header.notes {
        blocks.push(field("Notes", notes.clone()));
    }
    blocks.push(Block::Note(SCOPE_NOTE.to_owned()));

    blocks.push(Block::Heading("Summary".to_owned()));
    if risks.is_empty() {
        blocks.push(Block::Paragraph(
            "No risk was open in the register.".to_owned(),
        ));
    } else {
        blocks.extend(summary(risks, header.captured_on));
        blocks.push(Block::Heading(format!("Risk register ({})", risks.len())));
        blocks.push(register_table(risks, header.captured_on));
        blocks.push(Block::Note(RATING_NOTE.to_owned()));
    }
    if let Some(method) = &snapshot.method {
        blocks.extend(method_blocks(method));
    }
    if !risks.is_empty() {
        blocks.push(Block::Heading("Each risk in detail".to_owned()));
        for risk in risks {
            blocks.extend(risk_blocks(risk, header.captured_on));
        }
    }
    blocks.push(Block::Note(format!(
        "Content fingerprint (SHA-256): {}",
        header.content_digest
    )));
    Document {
        title: header.title.clone(),
        blocks,
        footer: Some(format!(
            "Risk register frozen on {}",
            day(header.captured_on)
        )),
        language: ENGLISH,
    }
}

fn field(label: &str, value: String) -> Block {
    Block::Field {
        label: label.to_owned(),
        value,
    }
}

const fn level(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Low => "Low",
        RiskLevel::Medium => "Medium",
        RiskLevel::High => "High",
    }
}

/// The higher of a likelihood and an impact; `None` unless both were assessed, as in the register.
fn peak(likelihood: Option<RiskLevel>, impact: Option<RiskLevel>) -> Option<RiskLevel> {
    let (likelihood, impact) = likelihood.zip(impact)?;
    Some(if likelihood.score() > impact.score() {
        likelihood
    } else {
        impact
    })
}

fn inherent(risk: &FrozenRiskEntry) -> Option<RiskLevel> {
    peak(risk.likelihood, risk.impact)
}

fn residual(risk: &FrozenRiskEntry) -> Option<RiskLevel> {
    peak(risk.residual_likelihood, risk.residual_impact)
}

/// "High (4 × 5)", or "High" for a snapshot frozen before it kept the scores.
fn rating(rated: Option<RiskLevel>, likelihood: Option<i16>, impact: Option<i16>) -> String {
    match (rated, likelihood.zip(impact)) {
        (None, _) => NOT_ASSESSED.to_owned(),
        (Some(rated), Some((likelihood, impact))) => {
            format!("{} ({likelihood} × {impact})", level(rated))
        }
        (Some(rated), None) => level(rated).to_owned(),
    }
}

fn inherent_text(risk: &FrozenRiskEntry) -> String {
    rating(inherent(risk), risk.likelihood_score, risk.impact_score)
}

fn residual_text(risk: &FrozenRiskEntry) -> String {
    rating(
        residual(risk),
        risk.residual_likelihood_score,
        risk.residual_impact_score,
    )
}

const fn strategy(strategy: RiskTreatmentStrategy) -> &'static str {
    match strategy {
        RiskTreatmentStrategy::Mitigate => "Reduce (Mitigate)",
        RiskTreatmentStrategy::Accept => "Accept",
        RiskTreatmentStrategy::Avoid => "Avoid",
        RiskTreatmentStrategy::Transfer => "Transfer",
    }
}

fn treatment(treatment: Option<&RiskTreatment>) -> &'static str {
    treatment.map_or("No treatment recorded", |plan| strategy(plan.strategy))
}

/// The next review the snapshot holds. One frozen before risks had their own review dates holds
/// only that of an approved acceptance.
fn next_review(risk: &FrozenRiskEntry) -> Option<NaiveDate> {
    risk.next_review_on.or_else(|| {
        risk.acceptance.as_ref().and_then(|acceptance| {
            matches!(
                acceptance.state,
                RiskAcceptanceState::Approved | RiskAcceptanceState::ReviewDue
            )
            .then_some(acceptance.review_on)
        })
    })
}

fn review_overdue(risk: &FrozenRiskEntry, captured_on: NaiveDate) -> bool {
    next_review(risk).is_some_and(|date| date < captured_on)
}

fn review(risk: &FrozenRiskEntry, captured_on: NaiveDate) -> String {
    match next_review(risk) {
        None => NO_REVIEW_DATE.to_owned(),
        Some(date) if review_overdue(risk, captured_on) => format!("{} (overdue)", day(date)),
        Some(date) => day(date),
    }
}

fn summary(risks: &[FrozenRiskEntry], captured_on: NaiveDate) -> Vec<Block> {
    let rows = [
        Some(RiskLevel::High),
        Some(RiskLevel::Medium),
        Some(RiskLevel::Low),
        None,
    ]
    .map(|rated| {
        let count = |of: fn(&FrozenRiskEntry) -> Option<RiskLevel>| {
            risks
                .iter()
                .filter(|risk| of(risk) == rated)
                .count()
                .to_string()
        };
        vec![
            rated.map_or(NOT_ASSESSED, level).to_owned(),
            count(inherent),
            count(residual),
        ]
    });
    let actions = || risks.iter().flat_map(|risk| &risk.treatment_items);
    let unfinished = actions()
        .filter(|item| item.status != RiskTreatmentItemStatus::Completed)
        .count();
    let overdue = actions().filter(|item| item.overdue_as_of_capture).count();
    vec![
        table(
            &["Rating", "Inherent rating", "Residual rating"],
            rows.to_vec(),
        ),
        field(
            "Risks past their review date",
            risks
                .iter()
                .filter(|risk| review_overdue(risk, captured_on))
                .count()
                .to_string(),
        ),
        field(
            "Unfinished treatment actions",
            if overdue == 0 {
                unfinished.to_string()
            } else {
                format!("{unfinished}, of which {overdue} overdue")
            },
        ),
    ]
}

fn register_table(risks: &[FrozenRiskEntry], captured_on: NaiveDate) -> Block {
    table(
        &[
            "Risk",
            "Owner",
            "Inherent rating",
            "Treatment",
            "Residual rating",
            "Next review",
        ],
        risks
            .iter()
            .map(|risk| {
                vec![
                    risk.title.clone(),
                    person_name(&risk.owner),
                    inherent_text(risk),
                    treatment(risk.treatment.as_ref()).to_owned(),
                    residual_text(risk),
                    review(risk, captured_on),
                ]
            })
            .collect(),
    )
}

fn method_blocks(method: &RiskAssessmentMethod) -> Vec<Block> {
    let criteria = |criteria: &RiskScaleCriteria| {
        format!(
            "Low: {}\nMedium: {}\nHigh: {}",
            criteria.low, criteria.medium, criteria.high
        )
    };
    vec![
        Block::Heading("Assessment method".to_owned()),
        Block::Paragraph(method.title.clone()),
        field("Likelihood", criteria(&method.likelihood_criteria)),
        field("Impact", criteria(&method.impact_criteria)),
        field(
            "How the rating is worked out",
            method.rating_matrix_note.clone(),
        ),
        field(
            "When a risk may be accepted",
            method.acceptance_criteria.clone(),
        ),
        field(
            "How often risks are reviewed",
            method.review_cadence_note.clone(),
        ),
    ]
}

fn risk_blocks(risk: &FrozenRiskEntry, captured_on: NaiveDate) -> Vec<Block> {
    let mut blocks = vec![
        Block::Subheading(risk.title.clone()),
        Block::Paragraph(risk.risk_statement.clone()),
        field("Owner", person_name(&risk.owner)),
        field("Inherent rating", inherent_text(risk)),
        field(
            "Treatment",
            match &risk.treatment {
                Some(plan) => format!("{}\n{}", strategy(plan.strategy), plan.rationale),
                None => treatment(None).to_owned(),
            },
        ),
        field("Residual rating", residual_text(risk)),
        field("Next review", review(risk, captured_on)),
    ];
    if let Some(acceptance) = &risk.acceptance {
        blocks.push(field("Acceptance", acceptance_text(acceptance)));
    }
    if let Some(signed) = &risk.owner_acceptance {
        blocks.push(field(
            "Accepted by the risk owner",
            format!(
                "{}, {}",
                person_name(&signed.accepted_by),
                instant(signed.accepted_at)
            ),
        ));
    }
    if !risk.scope_entries.is_empty() {
        blocks.push(field(
            "Affected scope",
            lines(risk.scope_entries.iter().map(|entry| {
                let kind = match entry.kind {
                    FrozenScopeKind::System => "system",
                    FrozenScopeKind::Entity => "entity",
                    FrozenScopeKind::Environment => "environment",
                };
                format!("{} ({kind})", entry.name)
            })),
        ));
    }
    if !risk.treatment_items.is_empty() {
        blocks.push(field(
            "Treatment actions",
            lines(risk.treatment_items.iter().map(action_text)),
        ));
    }
    if !risk.linked_controls.is_empty() {
        blocks.push(field(
            "Controls",
            lines(
                risk.linked_controls
                    .iter()
                    .map(|control| control.control_title.clone()),
            ),
        ));
    }
    if !risk.annex_a_codes.is_empty() {
        blocks.push(field(
            "ISO/IEC 27001 Annex A references",
            risk.annex_a_codes.join(", "),
        ));
    }
    blocks.push(Block::Note(format!(
        "Risk {}, revision {}",
        risk.risk_id, risk.risk_revision
    )));
    blocks
}

fn acceptance_text(acceptance: &RiskAcceptance) -> String {
    let state = match acceptance.state {
        RiskAcceptanceState::Pending => "Waiting for approval",
        RiskAcceptanceState::Approved => "Approved",
        RiskAcceptanceState::ReviewDue => "Approved, review overdue",
        RiskAcceptanceState::Rejected => "Rejected",
        RiskAcceptanceState::Withdrawn => "Withdrawn",
        RiskAcceptanceState::Lapsed => "Never decided",
        RiskAcceptanceState::Superseded => "For an earlier version of the risk",
    };
    let decided = acceptance.decision.as_ref().map(|decision| {
        let alone = if decision.single_operator {
            ", without an independent approver"
        } else {
            ""
        };
        format!(
            ", decided by {} on {}{alone}",
            person_name(&decision.decided_by),
            day(decision.decided_at.date_naive())
        )
    });
    format!(
        "{state}{}\n{}",
        decided.unwrap_or_default(),
        acceptance.reason
    )
}

fn action_text(item: &FrozenTreatmentItem) -> String {
    let state = match item.status {
        RiskTreatmentItemStatus::Completed => "completed".to_owned(),
        RiskTreatmentItemStatus::Open | RiskTreatmentItemStatus::InProgress => {
            let overdue = if item.overdue_as_of_capture {
                ", overdue"
            } else {
                ""
            };
            format!("due {}{overdue}", day(item.due_on))
        }
    };
    format!("{}: {}, {state}", item.title, person_name(&item.owner))
}

fn lines(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join("\n")
}

/// A table of plain text: nothing a person typed is read as Markdown.
fn table(header: &[&str], rows: Vec<Vec<String>>) -> Block {
    let row = |cells: Vec<String>| format!("| {} |\n", cells.join(" | "));
    let mut text = row(header.iter().map(|cell| (*cell).to_owned()).collect());
    text.push_str(&row(vec!["---".to_owned(); header.len()]));
    for cells in rows {
        text.push_str(&row(cells.iter().map(|cell| plain_cell(cell)).collect()));
    }
    Block::Markdown(text)
}

/// `text` on one line, with every character Markdown could read as markup escaped.
fn plain_cell(text: &str) -> String {
    let mut cell = String::with_capacity(text.len());
    for character in text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
    {
        if character.is_ascii_punctuation() {
            cell.push('\\');
        }
        cell.push(character);
    }
    cell
}
