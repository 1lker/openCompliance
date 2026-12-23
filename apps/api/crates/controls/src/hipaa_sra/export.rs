//! One version of an assessment as CSV: every safeguard of the catalogue, answered or not, then
//! every threat, rated or not, with spreadsheet formula prefixes neutralised.

use chrono::{DateTime, Utc};

use super::{
    Assessment, SafeguardStatus,
    catalogue::{HipaaSraCatalogue, Safeguard, Threat},
};
use crate::{
    AppError, ErrorCode,
    control_register::{policies::roster::csv_safe_cell, program_risks::RiskLevel},
    people::PersonRef,
};

const HEADER: [&str; 14] = [
    "Section",
    "Reference",
    "Title",
    "Family or source",
    "Required",
    "Status or applicable",
    "Likelihood",
    "Impact",
    "Likelihood x impact",
    "Band",
    "Linked risk ID",
    "Note",
    "Answered by",
    "Answered at",
];

fn status_label(status: SafeguardStatus) -> &'static str {
    match status {
        SafeguardStatus::Implemented => "Implemented",
        SafeguardStatus::Partial => "Partly implemented",
        SafeguardStatus::NotImplemented => "Not implemented",
        SafeguardStatus::NotApplicable => "Not applicable",
    }
}

/// The register's band for a rated threat: the higher band of its likelihood and impact, as the
/// risk register rates a risk.
fn band_label(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Low => "Low",
        RiskLevel::Medium => "Medium",
        RiskLevel::High => "High",
    }
}

fn who(person: &PersonRef) -> &str {
    if person.display_name.is_empty() {
        &person.id
    } else {
        &person.display_name
    }
}

fn when(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn safeguard_row(safeguard: &Safeguard, assessment: &Assessment) -> [String; 14] {
    let answer = assessment
        .safeguards
        .iter()
        .find(|answer| answer.safeguard_id == safeguard.id);
    let title = match &safeguard.specification {
        Some(specification) => format!("{}: {specification}", safeguard.standard),
        None => safeguard.standard.clone(),
    };
    [
        "Safeguard".to_owned(),
        safeguard.id.clone(),
        title,
        safeguard.family.label().to_owned(),
        if safeguard.required {
            "Required"
        } else {
            "Addressable"
        }
        .to_owned(),
        answer
            .map_or("Not answered", |a| status_label(a.status))
            .to_owned(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        answer.map(|a| a.note.clone()).unwrap_or_default(),
        answer
            .map(|a| who(&a.answered_by).to_owned())
            .unwrap_or_default(),
        answer.map(|a| when(a.answered_at)).unwrap_or_default(),
    ]
}

fn threat_row(threat: &Threat, assessment: &Assessment) -> [String; 14] {
    let rating = assessment
        .threats
        .iter()
        .find(|rating| rating.threat_key == threat.key);
    let score = |value: Option<i16>| value.map(|v| v.to_string()).unwrap_or_default();
    let applicable = rating.map_or("Not rated", |r| {
        if r.applicable {
            "Applicable"
        } else {
            "Not applicable"
        }
    });
    let product = rating
        .filter(|r| r.applicable)
        .and_then(|r| r.likelihood.zip(r.impact))
        .map(|(likelihood, impact)| likelihood * impact);
    let band = rating
        .filter(|r| r.applicable)
        .and_then(|r| r.likelihood.zip(r.impact))
        .map(|(likelihood, impact)| band_label(RiskLevel::of_score(likelihood.max(impact))));
    [
        "Threat".to_owned(),
        threat.key.clone(),
        threat.title.clone(),
        threat.source.label().to_owned(),
        String::new(),
        applicable.to_owned(),
        score(rating.and_then(|r| r.likelihood)),
        score(rating.and_then(|r| r.impact)),
        score(product),
        band.unwrap_or_default().to_owned(),
        rating.and_then(|r| r.risk_id.clone()).unwrap_or_default(),
        rating.map(|r| r.note.clone()).unwrap_or_default(),
        rating
            .map(|r| who(&r.rated_by).to_owned())
            .unwrap_or_default(),
        rating.map(|r| when(r.rated_at)).unwrap_or_default(),
    ]
}

pub(super) fn render(
    catalogue: &HipaaSraCatalogue,
    assessment: &Assessment,
) -> Result<Vec<u8>, AppError> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(
            open_compliance_core::attachment::CSV_BOM
                .as_bytes()
                .to_vec(),
        );
    let fail = |_| AppError::internal(ErrorCode::AccessUnavailable);
    writer.write_record(HEADER).map_err(fail)?;
    let rows = catalogue
        .safeguards
        .iter()
        .map(|safeguard| safeguard_row(safeguard, assessment))
        .chain(
            catalogue
                .threats
                .iter()
                .map(|threat| threat_row(threat, assessment)),
        );
    for row in rows {
        writer
            .write_record(row.iter().map(String::as_str).map(csv_safe_cell))
            .map_err(fail)?;
    }
    writer
        .into_inner()
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
}
