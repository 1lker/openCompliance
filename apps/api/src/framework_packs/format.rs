//! Framework pack data format, shared by shipped packs and operator imports.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

pub(crate) const FORMAT_VERSION: u32 = 1;
pub(crate) const IDENTIFIER_MAX: usize = 64;
pub(crate) const EDITION_MAX: usize = 32;
const TITLE_MAX: usize = 160;
const NOTE_MAX: usize = 2000;
const CSV_HEADER: [&str; 3] = ["identifier", "title", "parent"];

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PackFile {
    pub(crate) format_version: u32,
    pub(crate) framework: String,
    pub(crate) name: String,
    pub(crate) edition: String,
    pub(crate) source_note: String,
    pub(crate) licence_note: String,
    /// Free-text citation framework whose references this pack can resolve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) legacy_framework: Option<String>,
    /// A shipped pack's policy list. Only the shipped catalogue reads it; an imported file's
    /// list is ignored, so a shipped pack file imports as is.
    #[serde(default, skip_serializing)]
    pub(crate) required_policies: Option<serde::de::IgnoredAny>,
    pub(crate) requirements: Vec<RequirementEntry>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RequirementEntry {
    pub(crate) identifier: String,
    pub(crate) title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
}

/// One validation problem. `line` is the 1-based CSV line when the pack came from CSV,
/// otherwise the 1-based requirement position.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PackProblem {
    pub(crate) code: ProblemCode,
    #[schema(required = true)]
    pub(crate) line: Option<usize>,
    #[schema(required = true)]
    pub(crate) identifier: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProblemCode {
    MalformedFile,
    UnsupportedFormatVersion,
    InvalidFramework,
    InvalidEdition,
    InvalidName,
    InvalidNote,
    UnknownLegacyFramework,
    NoRequirements,
    InvalidIdentifier,
    DuplicateIdentifier,
    EmptyTitle,
    InvalidTitle,
    InvalidDescription,
    MissingParent,
    ParentCycle,
    MalformedRow,
    NoControls,
    InvalidObjective,
    InvalidScope,
    InvalidReviewInterval,
    UnknownRequirement,
    AmbiguousRequirement,
}

impl PackProblem {
    pub(crate) fn new(code: ProblemCode, line: Option<usize>, identifier: Option<&str>) -> Self {
        Self {
            code,
            line,
            identifier: identifier.map(str::to_owned),
        }
    }
}

/// A pack that passed validation, with requirements in file order.
#[derive(Clone, Debug)]
pub(crate) struct ValidPack {
    pub(crate) file: PackFile,
    pub(crate) digest: String,
}

impl ValidPack {
    /// Requirements users can map controls to: every entry that is not a section (a parent of another entry).
    pub(crate) fn requirement_count(&self) -> i64 {
        let parents: HashSet<&str> = self
            .file
            .requirements
            .iter()
            .filter_map(|requirement| requirement.parent.as_deref())
            .collect();
        self.file
            .requirements
            .iter()
            .filter(|requirement| !parents.contains(requirement.identifier.as_str()))
            .count() as i64
    }
}

pub(crate) fn parse_json(text: &str) -> Result<ValidPack, Vec<PackProblem>> {
    let file: PackFile = serde_json::from_str(text).map_err(|error| {
        vec![PackProblem::new(
            ProblemCode::MalformedFile,
            Some(error.line()),
            None,
        )]
    })?;
    validate(file, None)
}

/// Metadata an operator supplies next to a CSV of requirements.
pub(crate) struct CsvHeader {
    pub(crate) framework: String,
    pub(crate) name: String,
    pub(crate) edition: String,
    pub(crate) source_note: String,
    pub(crate) licence_note: String,
}

pub(crate) fn parse_csv(header: CsvHeader, text: &str) -> Result<ValidPack, Vec<PackProblem>> {
    let (rows, mut problems) = csv_rows(text, &CSV_HEADER);
    let mut requirements = Vec::new();
    let mut row_lines = Vec::new();
    for (line, fields) in rows {
        let [identifier, title, parent] = match <[String; 3]>::try_from(fields.clone()) {
            Ok(row) => row,
            Err(_) => match <[String; 2]>::try_from(fields) {
                Ok([identifier, title]) => [identifier, title, String::new()],
                Err(_) => {
                    problems.push(PackProblem::new(
                        ProblemCode::MalformedRow,
                        Some(line),
                        None,
                    ));
                    continue;
                }
            },
        };
        let parent = parent.trim();
        requirements.push(RequirementEntry {
            identifier: identifier.trim().to_owned(),
            title,
            parent: (!parent.is_empty()).then(|| parent.to_owned()),
            description: None,
        });
        row_lines.push(line);
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    validate(
        PackFile {
            format_version: FORMAT_VERSION,
            framework: header.framework,
            name: header.name,
            edition: header.edition,
            source_note: header.source_note,
            licence_note: header.licence_note,
            legacy_framework: None,
            required_policies: None,
            requirements,
        },
        Some(&row_lines),
    )
}

/// Non-blank CSV rows with their 1-based line numbers, leaving out a leading row that names
/// the columns of `header`, plus a problem for each line that is not valid CSV.
pub(crate) fn csv_rows(
    text: &str,
    header: &[&str],
) -> (Vec<(usize, Vec<String>)>, Vec<PackProblem>) {
    let mut problems = Vec::new();
    let mut rows = Vec::new();
    let mut first = true;
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.trim().is_empty() {
            continue;
        }
        let Some(fields) = split_csv_line(raw) else {
            problems.push(PackProblem::new(
                ProblemCode::MalformedRow,
                Some(line),
                None,
            ));
            continue;
        };
        if std::mem::take(&mut first) && is_header(&fields, header) {
            continue;
        }
        rows.push((line, fields));
    }
    (rows, problems)
}

/// True when the row names the leading columns of `header`, in order.
fn is_header(fields: &[String], header: &[&str]) -> bool {
    fields
        .iter()
        .map(|field| field.trim().to_ascii_lowercase())
        .eq(header
            .iter()
            .take(fields.len())
            .map(|name| (*name).to_owned()))
}

/// Splits one RFC 4180 line. Quoted fields may contain commas and doubled quotes,
/// but not line breaks.
fn split_csv_line(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        let mut field = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '"' if chars.peek() == Some(&'"') => {
                        chars.next();
                        field.push('"');
                    }
                    '"' => break,
                    character => field.push(character),
                }
            }
            match chars.next() {
                None => {
                    fields.push(field);
                    return Some(fields);
                }
                Some(',') => fields.push(field),
                Some(_) => return None,
            }
        } else {
            loop {
                match chars.next() {
                    None => {
                        fields.push(field);
                        return Some(fields);
                    }
                    Some(',') => break,
                    Some('"') => return None,
                    Some(character) => field.push(character),
                }
            }
            fields.push(field);
        }
    }
}

pub(crate) fn validate(
    mut file: PackFile,
    csv_lines: Option<&[usize]>,
) -> Result<ValidPack, Vec<PackProblem>> {
    let mut problems = Vec::new();
    let line_of = |index: usize| Some(csv_lines.map_or(index + 1, |lines| lines[index]));
    if file.format_version != FORMAT_VERSION {
        problems.push(PackProblem::new(
            ProblemCode::UnsupportedFormatVersion,
            None,
            None,
        ));
    }
    file.framework = file.framework.trim().to_ascii_lowercase();
    if !slug(&file.framework, IDENTIFIER_MAX) {
        problems.push(PackProblem::new(ProblemCode::InvalidFramework, None, None));
    }
    file.edition = file.edition.trim().to_ascii_lowercase();
    if !slug(&file.edition, EDITION_MAX) {
        problems.push(PackProblem::new(ProblemCode::InvalidEdition, None, None));
    }
    match text(&file.name, TITLE_MAX) {
        Some(name) => file.name = name,
        None => problems.push(PackProblem::new(ProblemCode::InvalidName, None, None)),
    }
    for note in [&mut file.source_note, &mut file.licence_note] {
        match text(note, NOTE_MAX) {
            Some(value) => *note = value,
            None => problems.push(PackProblem::new(ProblemCode::InvalidNote, None, None)),
        }
    }
    if file
        .legacy_framework
        .as_deref()
        .is_some_and(|framework| !matches!(framework, "soc2" | "iso27001"))
    {
        problems.push(PackProblem::new(
            ProblemCode::UnknownLegacyFramework,
            None,
            None,
        ));
    }
    if file.requirements.is_empty() {
        problems.push(PackProblem::new(ProblemCode::NoRequirements, None, None));
    }

    let mut seen = HashSet::new();
    for (index, requirement) in file.requirements.iter_mut().enumerate() {
        let identifier = requirement.identifier.as_str();
        if !identifier_shape(identifier) {
            problems.push(PackProblem::new(
                ProblemCode::InvalidIdentifier,
                line_of(index),
                Some(identifier),
            ));
        } else if !seen.insert(identifier.to_owned()) {
            problems.push(PackProblem::new(
                ProblemCode::DuplicateIdentifier,
                line_of(index),
                Some(identifier),
            ));
        }
        if requirement.title.trim().is_empty() {
            problems.push(PackProblem::new(
                ProblemCode::EmptyTitle,
                line_of(index),
                Some(identifier),
            ));
        } else {
            match text(&requirement.title, TITLE_MAX) {
                Some(title) => requirement.title = title,
                None => problems.push(PackProblem::new(
                    ProblemCode::InvalidTitle,
                    line_of(index),
                    Some(identifier),
                )),
            }
        }
        if let Some(description) = &requirement.description {
            match text(description, NOTE_MAX) {
                Some(value) => requirement.description = Some(value),
                None => problems.push(PackProblem::new(
                    ProblemCode::InvalidDescription,
                    line_of(index),
                    Some(identifier),
                )),
            }
        }
    }

    let parents: HashMap<&str, Option<&str>> = file
        .requirements
        .iter()
        .map(|requirement| {
            (
                requirement.identifier.as_str(),
                requirement.parent.as_deref(),
            )
        })
        .collect();
    for (index, requirement) in file.requirements.iter().enumerate() {
        if let Some(parent) = requirement.parent.as_deref()
            && !parents.contains_key(parent)
        {
            problems.push(PackProblem::new(
                ProblemCode::MissingParent,
                line_of(index),
                Some(&requirement.identifier),
            ));
        }
    }
    for (index, requirement) in file.requirements.iter().enumerate() {
        let mut visited = HashSet::from([requirement.identifier.as_str()]);
        let mut current = requirement.parent.as_deref();
        while let Some(parent) = current {
            if !visited.insert(parent) {
                problems.push(PackProblem::new(
                    ProblemCode::ParentCycle,
                    line_of(index),
                    Some(&requirement.identifier),
                ));
                break;
            }
            current = parents.get(parent).copied().flatten();
        }
    }

    if !problems.is_empty() {
        return Err(problems);
    }
    let digest = digest(&file);
    Ok(ValidPack { file, digest })
}

/// Content digest over the normalized pack, so identical imports are recognised
/// regardless of formatting or source format.
fn digest(file: &PackFile) -> String {
    let canonical = serde_json::to_vec(file).unwrap_or_default();
    Sha256::digest(canonical)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn text(value: &str, maximum: usize) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !value.contains('\0') && value.chars().count() <= maximum)
        .then(|| value.to_owned())
}

fn slug(value: &str, maximum: usize) -> bool {
    value.len() <= maximum
        && value.split(['.', '_', '-']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn identifier_shape(value: &str) -> bool {
    value.len() <= IDENTIFIER_MAX
        && value
            .split(['.', '_', '-'])
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework_packs::catalogue;

    fn pack(requirements: &[(&str, &str, Option<&str>)]) -> PackFile {
        PackFile {
            format_version: FORMAT_VERSION,
            framework: "internal".into(),
            name: "Internal".into(),
            edition: "1".into(),
            source_note: "Operator defined".into(),
            licence_note: "Internal use".into(),
            legacy_framework: None,
            required_policies: None,
            requirements: requirements
                .iter()
                .map(|(identifier, title, parent)| RequirementEntry {
                    identifier: (*identifier).into(),
                    title: (*title).into(),
                    parent: parent.map(Into::into),
                    description: None,
                })
                .collect(),
        }
    }

    fn codes(result: Result<ValidPack, Vec<PackProblem>>) -> Vec<(ProblemCode, Option<String>)> {
        result
            .unwrap_err()
            .into_iter()
            .map(|problem| (problem.code, problem.identifier))
            .collect()
    }

    #[test]
    fn every_shipped_pack_loads() {
        let packs = catalogue::all();
        assert_eq!(packs.len(), 3);
        let iso = packs
            .iter()
            .find(|pack| pack.file.framework == "iso-iec-27001")
            .unwrap();
        let annex = iso
            .file
            .requirements
            .iter()
            .filter(|requirement| {
                requirement.identifier.starts_with("A.")
                    && requirement.identifier.matches('.').count() == 2
            })
            .count();
        assert_eq!(annex, 93);
        let soc2 = packs
            .iter()
            .find(|pack| pack.file.framework == "aicpa-soc2-security")
            .unwrap();
        assert_eq!(
            soc2.file
                .requirements
                .iter()
                .filter(|requirement| requirement.parent.is_some())
                .count(),
            33
        );
    }

    #[test]
    fn duplicate_missing_parent_and_cycle_name_the_identifier() {
        assert_eq!(
            codes(validate(
                pack(&[("A", "One", None), ("A", "Two", None)]),
                None
            )),
            [(ProblemCode::DuplicateIdentifier, Some("A".into()))]
        );
        assert_eq!(
            codes(validate(pack(&[("A", "One", Some("Z"))]), None)),
            [(ProblemCode::MissingParent, Some("A".into()))]
        );
        let cycle = codes(validate(
            pack(&[("A", "One", Some("B")), ("B", "Two", Some("A"))]),
            None,
        ));
        assert_eq!(
            cycle,
            [
                (ProblemCode::ParentCycle, Some("A".into())),
                (ProblemCode::ParentCycle, Some("B".into()))
            ]
        );
        assert_eq!(
            codes(validate(pack(&[("A", "One", Some("A"))]), None)),
            [(ProblemCode::ParentCycle, Some("A".into()))]
        );
        assert_eq!(
            codes(validate(pack(&[("A", "  ", None)]), None)),
            [(ProblemCode::EmptyTitle, Some("A".into()))]
        );
        assert_eq!(
            codes(validate(pack(&[]), None)),
            [(ProblemCode::NoRequirements, None)]
        );
    }

    fn header() -> CsvHeader {
        CsvHeader {
            framework: "Internal".into(),
            name: "Internal".into(),
            edition: "2026".into(),
            source_note: "Operator defined".into(),
            licence_note: "Internal use".into(),
        }
    }

    #[test]
    fn csv_reports_problems_by_line() {
        let text = "identifier,title,parent\nR1,Root,\nR2,\"Child, quoted\",R1\nR3,Broken\"quote,\nR4,Orphan,R9\n";
        let problems = parse_csv(header(), text).unwrap_err();
        assert_eq!(
            problems,
            [PackProblem::new(ProblemCode::MalformedRow, Some(4), None)]
        );
        let problems = parse_csv(
            header(),
            "identifier,title,parent\nR1,Root,\n\nR4,Orphan,R9\n",
        )
        .unwrap_err();
        assert_eq!(
            problems,
            [PackProblem::new(
                ProblemCode::MissingParent,
                Some(4),
                Some("R4")
            )]
        );
    }

    #[test]
    fn requirement_count_leaves_out_sections() {
        let pack = parse_csv(header(), "S,Section\nS.1,One,S\nS.2,Two,S\nT,Top\n").unwrap();
        assert_eq!(pack.file.requirements.len(), 4);
        assert_eq!(pack.requirement_count(), 3);
        let iso = catalogue::all()
            .iter()
            .find(|pack| pack.file.framework == "iso-iec-27001")
            .unwrap();
        assert!(iso.requirement_count() < iso.file.requirements.len() as i64);
    }

    #[test]
    fn csv_and_json_with_the_same_content_share_a_digest() {
        let csv = parse_csv(header(), "R1,Root\nR2,\"Child, quoted\",R1\n").unwrap();
        assert_eq!(csv.file.framework, "internal");
        assert_eq!(csv.file.requirements[1].title, "Child, quoted");
        let json = serde_json::to_string(&csv.file).unwrap();
        assert_eq!(parse_json(&json).unwrap().digest, csv.digest);
    }
}
