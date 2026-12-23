//! What every register's CSV import shares: the preview that names each problem by line before
//! anything is saved, how a row is matched with a record that is already there, and the checks an
//! import runs before it writes. Each register keeps its own columns, its own reading of a row
//! and its own write (`import` in `control_register::program_risks`, in vendors, in assets and,
//! for people, in `control_register::policies::audience`).
//!
//! An import only adds records. A row whose name, or a person's address, is on the register is
//! left out and shown with the record it matched, so the same file can be imported again and
//! nothing is overwritten.

use std::collections::{HashMap, HashSet};

use chrono::{Datelike, NaiveDate};
use open_compliance_core::canonical_json::sha256_hex;
pub use open_compliance_parsers::register_csv::Column;
use open_compliance_parsers::register_csv::{self, FileProblem, Row, Table};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, not_found},
    limits::EMAIL_MAX,
    people::PersonRef,
    route_guard::{ANY_INTERNAL_MEMBER, Admits},
    valid_id,
};

/// The column that names a record's owner, in every register.
pub const OWNER: &str = "owner";
/// How much of a refused cell an answer repeats, in characters: enough to find it in the file.
const SHOWN_VALUE_MAX: usize = 80;
/// The most problems one row's answer names. A row with more is corrected in more than one go.
const ROW_PROBLEMS_MAX: usize = 20;
/// The most unread headers an answer names.
const UNUSED_COLUMNS_MAX: usize = 50;
/// The dates that read one way everywhere: year first, and the dotted form with the day first, into
/// which spreadsheets turn the first in many countries. A date with slashes could be either order.
const DATE_FORMATS: [&str; 2] = ["%Y-%m-%d", "%d.%m.%Y"];
/// What separates the values of a cell that holds a list, beside a line break.
const LIST_SEPARATORS: [char; 4] = [',', ';', '|', '\n'];

/// The file, and what stands in where a row leaves a value out.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterImportFile {
    pub workspace_id: String,
    pub member_id: String,
    /// The file's text: a header, then up to 1,000 records.
    csv: String,
    /// Owns each record whose row names no owner, or one who cannot own it. Required for risks
    /// and vendors; an asset may have no owner.
    #[serde(default)]
    default_owner_member_id: Option<String>,
    /// The review date of each asset whose row has none. Required for assets, unused elsewhere.
    #[serde(default)]
    pub default_review_due_on: Option<NaiveDate>,
}

impl RegisterImportFile {
    fn bind(&self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyRegisterImport {
    pub file: RegisterImportFile,
    /// Makes a retry import the file once.
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// The `digest` of the preview the member confirmed.
    preview_digest: String,
}

impl ApplyRegisterImport {
    /// Checks that the request is this session's, and names it and the file it imports: a retry
    /// has both, another file under the same ID only the first.
    ///
    /// # Errors
    ///
    /// Refuses a request of another session, and a malformed request ID.
    pub fn request(&self, member: &Member) -> Result<ImportRequest, AppError> {
        self.file.bind(member)?;
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        let content = serde_json::to_vec(&self.file).map_err(|_| invalid())?;
        Ok(ImportRequest {
            id: format!("csv:{}", self.request_id),
            file_digest: sha256_hex(&content),
        })
    }
}

/// One confirmed import. The colon in its ID keeps it apart from the IDs a client can send.
pub struct ImportRequest {
    pub id: String,
    pub file_digest: String,
}

/// What an import does with a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportOutcome {
    /// Added as a new record.
    New,
    /// Left out: a record with this name or address is on the register, and stays as it is.
    Existing,
    /// Left out until the row is corrected.
    Problem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportIssueCode {
    /// The cell is blank.
    Required,
    /// Longer than `limit` characters.
    TooLong,
    /// More than `limit` values.
    TooMany,
    /// Not one of `allowed`.
    NotAllowed,
    /// Holds a character that cannot be stored or shown.
    InvalidCharacters,
    /// Not a date written as 2026-12-31 or 31.12.2026.
    InvalidDate,
    /// Not an https link.
    InvalidLink,
    /// Not an email address.
    InvalidEmail,
    /// Names nothing that exists.
    Unknown,
    /// Names more than one thing.
    Ambiguous,
    /// Given without the column named in `other`.
    NeedsOther,
    /// The same name, or a person's address, stands on the line in `line`.
    RepeatedInFile,
    /// The row has more cells than the header.
    ExtraCells,
    /// The named owner is not a team member; the default owner is used.
    OwnerUnknown,
    /// The named owner may not open the register's records; the default owner is used.
    OwnerNoAccess,
    /// More than one team member has this name; the default owner is used.
    OwnerAmbiguous,
    /// The address is that of someone recorded as having left.
    PersonLeft,
    /// The source of people lists an account with this address and does not count it as someone
    /// who works here.
    SourceDecides,
    /// Someone with this name is on the register under another address, or without one.
    SameName,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportIssue {
    pub code: ImportIssueCode,
    /// The column's header as the file writes it. Absent when the issue is about the whole row.
    #[serde(skip_serializing_if = "Option::is_none")]
    column: Option<String>,
    /// The start of the cell.
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<usize>,
    /// The values the column takes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    allowed: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    other: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<u32>,
}

impl ImportIssue {
    fn new(code: ImportIssueCode) -> Self {
        Self {
            code,
            column: None,
            value: None,
            limit: None,
            allowed: Vec::new(),
            other: None,
            line: None,
        }
    }
}

/// The record on the register that a row's name or address matches.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct ImportMatch {
    /// Absent for a team member the people directory has no record of yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Its name now, which may have changed since it had the row's name.
    pub name: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterImportRow {
    /// The line in the file, counted from 1 with the header.
    line: u32,
    #[schema(required = true)]
    name: Option<String>,
    /// The address a person is matched by. Absent for the other registers.
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    outcome: ImportOutcome,
    /// Who will own the new record.
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<PersonRef>,
    /// The record that is already there, for an `existing` row.
    #[serde(skip_serializing_if = "Option::is_none")]
    existing: Option<ImportMatch>,
    /// What to correct, at most 20; empty unless the outcome is `problem`.
    problems: Vec<ImportIssue>,
    /// What the import settles itself and the member should know.
    notes: Vec<ImportIssue>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportFileProblemCode {
    Empty,
    UnclosedQuote,
    MalformedQuote,
    MissingColumns,
    RepeatedColumn,
    TooManyRows,
}

/// Why nothing in the file could be read.
#[derive(Debug, Serialize, ToSchema)]
pub struct ImportFileProblem {
    code: ImportFileProblemCode,
    /// The columns the problem is about.
    columns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<usize>,
}

impl From<FileProblem> for ImportFileProblem {
    fn from(problem: FileProblem) -> Self {
        let (code, columns, line, limit) = match problem {
            FileProblem::Empty => (ImportFileProblemCode::Empty, vec![], None, None),
            FileProblem::UnclosedQuote { line } => (
                ImportFileProblemCode::UnclosedQuote,
                vec![],
                Some(line),
                None,
            ),
            FileProblem::MalformedQuote { line } => (
                ImportFileProblemCode::MalformedQuote,
                vec![],
                Some(line),
                None,
            ),
            FileProblem::MissingColumns(keys) => (
                ImportFileProblemCode::MissingColumns,
                keys.into_iter().map(str::to_owned).collect(),
                None,
                None,
            ),
            FileProblem::RepeatedColumn(header) => (
                ImportFileProblemCode::RepeatedColumn,
                vec![shown(&header)],
                None,
                None,
            ),
            FileProblem::TooManyRows => (
                ImportFileProblemCode::TooManyRows,
                vec![],
                None,
                Some(register_csv::MAX_ROWS),
            ),
        };
        Self {
            code,
            columns,
            line,
            limit,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisterImportPreview {
    pub access: Member,
    /// Names this preview when it is applied: another file, another default or a register that
    /// changed since gives another digest.
    digest: String,
    /// Set when the file could not be read; there are no rows then.
    #[serde(skip_serializing_if = "Option::is_none")]
    file_problem: Option<ImportFileProblem>,
    /// Headers of the file that no column of the register reads, at most 50.
    unused_columns: Vec<String>,
    /// Every record of the file, in its order.
    rows: Vec<RegisterImportRow>,
}

#[derive(Serialize, ToSchema)]
pub struct RegisterImportResult {
    pub access: Member,
    /// How many records this request added; the same answer for a retry.
    pub created: usize,
}

/// A row that will be added.
pub struct NewRecord<D> {
    pub line: u32,
    pub draft: D,
}

/// What importing the file would do to the register as it is now.
pub struct Plan<D> {
    digest: String,
    file_problem: Option<ImportFileProblem>,
    unused_columns: Vec<String>,
    rows: Vec<RegisterImportRow>,
    new: Vec<NewRecord<D>>,
}

impl<D> Plan<D> {
    pub fn preview(self, access: Member) -> RegisterImportPreview {
        RegisterImportPreview {
            access,
            digest: self.digest,
            file_problem: self.file_problem,
            unused_columns: self.unused_columns,
            rows: self.rows,
        }
    }

    /// The rows to add, when this is still what the member confirmed.
    pub fn confirmed(self, input: &ApplyRegisterImport) -> Result<Vec<NewRecord<D>>, AppError> {
        if self.digest != input.preview_digest {
            return Err(conflict(ErrorCode::ImportPreviewChanged));
        }
        Ok(self.new)
    }
}

/// How one register reads a file.
pub struct Format {
    pub columns: &'static [Column],
    /// The column that names a record.
    pub name: &'static str,
    pub name_max: usize,
    pub found_by: FoundBy,
    /// Whether a record must have an owner.
    pub owner_required: bool,
    /// Who may own a record.
    pub owners: Admits,
}

/// What tells whether a row's record is on the register already.
#[derive(Clone, Copy)]
pub enum FoundBy {
    Name,
    /// The address in this column, which a row must have. Two people can share a name.
    Email(&'static str),
}

/// A name or address a record has or had, for finding it again.
#[derive(sqlx::FromRow)]
pub struct KnownName {
    pub id: Option<i64>,
    /// The name it had, or its address.
    pub known_as: String,
    /// The name it has now.
    pub name: String,
}

/// Plans the import of `file`: reads each row with `read`, which reports what is wrong through
/// the [`RowReader`], and matches its name or address with `known`.
///
/// # Errors
///
/// Refuses a file of another session, and a default owner who may not own a record.
pub async fn plan<D>(
    connection: &mut PgConnection,
    member: &Member,
    file: &RegisterImportFile,
    format: &Format,
    known: Vec<KnownName>,
    mut read: impl FnMut(&mut RowReader<'_>, Option<&str>) -> Option<D>,
) -> Result<Plan<D>, AppError> {
    file.bind(member)?;
    let owners = Owners::load(connection, &member.workspace_id, &format.owners).await?;
    let default_owner = match &file.default_owner_member_id {
        Some(id) => Some(owners.by_id(id).ok_or_else(not_found)?),
        None if format.owner_required => return Err(invalid()),
        None => None,
    };
    let mut plan = Plan {
        digest: String::new(),
        file_problem: None,
        unused_columns: Vec::new(),
        rows: Vec::new(),
        new: Vec::new(),
    };
    match register_csv::read(&file.csv, format.columns) {
        Err(problem) => plan.file_problem = Some(problem.into()),
        Ok(table) => {
            let mut names = Names::new(known);
            for row in &table.rows {
                let mut reader = RowReader::new(&table, row);
                let owner = owners.for_row(&mut reader, default_owner);
                let name = reader.name(format.name, format.name_max);
                let (key_column, email) = match format.found_by {
                    FoundBy::Name => (format.name, None),
                    FoundBy::Email(column) => (column, reader.email(column)),
                };
                let draft = read(&mut reader, owner.map(|owner| owner.id.as_str()));
                let key = match format.found_by {
                    FoundBy::Name => name.as_deref(),
                    FoundBy::Email(_) => email.as_deref(),
                };
                let existing = key.and_then(|key| names.on_register(key));
                if existing.is_none()
                    && let Some(key) = key
                    && let Some(line) = names.repeated(key, row.line)
                {
                    reader.problem(ImportIssue {
                        column: Some(table.header(key_column)),
                        line: Some(line),
                        ..ImportIssue::new(ImportIssueCode::RepeatedInFile)
                    });
                }
                // A record that is there already stays as it is, so nothing about its row
                // needs correcting.
                let (outcome, problems, notes) = if existing.is_some() {
                    (ImportOutcome::Existing, vec![], vec![])
                } else if let (true, Some(draft)) = (reader.problems.is_empty(), draft) {
                    plan.new.push(NewRecord {
                        line: row.line,
                        draft,
                    });
                    (ImportOutcome::New, vec![], reader.notes)
                } else {
                    (ImportOutcome::Problem, reader.problems, vec![])
                };
                plan.rows.push(RegisterImportRow {
                    line: row.line,
                    name: name.or_else(|| table.cell(row, format.name).map(shown)),
                    email,
                    owner: owner.filter(|_| outcome == ImportOutcome::New).cloned(),
                    outcome,
                    existing,
                    problems,
                    notes,
                });
            }
            plan.unused_columns = table
                .unused_headers
                .iter()
                .take(UNUSED_COLUMNS_MAX)
                .map(|header| shown(header))
                .collect();
        }
    }
    let content = serde_json::to_vec(&(file, &plan.rows)).map_err(|_| invalid())?;
    plan.digest = sha256_hex(&content);
    Ok(plan)
}

/// The names on the register and those the file has used so far.
struct Names {
    known: HashMap<String, ImportMatch>,
    in_file: HashMap<String, u32>,
}

impl Names {
    fn new(records: Vec<KnownName>) -> Self {
        let mut known = HashMap::with_capacity(records.len());
        // A record that has the name now goes before one that only had it once.
        let (now, before): (Vec<_>, Vec<_>) = records
            .into_iter()
            .partition(|record| record.known_as == record.name);
        for record in now.into_iter().chain(before) {
            known
                .entry(name_key(&record.known_as))
                .or_insert(ImportMatch {
                    id: record.id.map(|id| id.to_string()),
                    name: record.name,
                });
        }
        Self {
            known,
            in_file: HashMap::new(),
        }
    }

    fn on_register(&self, name: &str) -> Option<ImportMatch> {
        self.known.get(&name_key(name)).cloned()
    }

    /// The earlier line that has the name, if any.
    fn repeated(&mut self, name: &str, line: u32) -> Option<u32> {
        let first = *self.in_file.entry(name_key(name)).or_insert(line);
        (first != line).then_some(first)
    }
}

/// Two names are the same when only case and spacing differ.
pub fn name_key(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// A choice as [`RowReader::optional_choice`] compares it. Any other mark stays, so `-1` and `3?`
/// are refused and never read as a score.
fn choice_key(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("_")
        .replace('-', "_")
        .to_lowercase()
}

/// The start of a cell, as an answer repeats it.
fn shown(value: &str) -> String {
    let mut start: String = value.chars().take(SHOWN_VALUE_MAX).collect();
    if start.len() < value.len() {
        start.push('…');
    }
    start.replace('\0', "")
}

/// The team members and whether each may own a record, found by member ID, email address or display name.
struct Owners {
    people: Vec<PersonRef>,
    /// Whether the person in the same place may own one of these records.
    may_own: Vec<bool>,
    /// Lowercased member IDs, addresses and names, with the place of the one person each names.
    named: HashMap<String, Option<usize>>,
}

impl Owners {
    async fn load(
        connection: &mut PgConnection,
        workspace: &str,
        owners: &Admits,
    ) -> Result<Self, AppError> {
        let members = sqlx::query_as::<_, (String, Option<String>, Option<String>, bool)>(
            sqlx::AssertSqlSafe(format!(
                "SELECT member.member_id, profile.display_name, profile.contact_email, {may_own}
             FROM workspace_members member
             LEFT JOIN workspace_member_profiles profile USING (workspace_id, member_id)
             WHERE member.workspace_id = $1 AND {team}
             ORDER BY member.member_id",
                may_own = owners.member_sql("member"),
                team = ANY_INTERNAL_MEMBER.member_sql("member"),
            )),
        )
        .bind(workspace)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
        let mut owners = Self {
            people: Vec::with_capacity(members.len()),
            may_own: Vec::with_capacity(members.len()),
            named: HashMap::new(),
        };
        for (place, (id, display_name, email, may_own)) in members.into_iter().enumerate() {
            let own: HashSet<String> = [Some(&id), display_name.as_ref(), email.as_ref()]
                .into_iter()
                .flatten()
                .map(|name| name_key(name))
                .collect();
            for name in own {
                owners
                    .named
                    .entry(name)
                    .and_modify(|found| *found = None)
                    .or_insert(Some(place));
            }
            owners.may_own.push(may_own);
            owners.people.push(PersonRef {
                id,
                display_name: display_name.or(email).unwrap_or_default(),
                active: Some(true),
                can_open: None,
            });
        }
        Ok(owners)
    }

    fn by_id(&self, id: &str) -> Option<&PersonRef> {
        let place = self.people.iter().position(|person| person.id == id)?;
        self.at(place)
    }

    /// The person at `place`, if they may own one of these records.
    fn at(&self, place: usize) -> Option<&PersonRef> {
        let may_own = self.may_own.get(place).copied().unwrap_or_default();
        self.people.get(place).filter(|_| may_own)
    }

    /// The owner the row names, or the default one with a note that says why.
    fn for_row<'a>(
        &'a self,
        reader: &mut RowReader<'_>,
        default: Option<&'a PersonRef>,
    ) -> Option<&'a PersonRef> {
        let Some(name) = reader.cell(OWNER) else {
            return default;
        };
        let code = match self.named.get(&name_key(name)) {
            Some(Some(place)) => match self.at(*place) {
                Some(owner) => return Some(owner),
                None => ImportIssueCode::OwnerNoAccess,
            },
            Some(None) => ImportIssueCode::OwnerAmbiguous,
            None => ImportIssueCode::OwnerUnknown,
        };
        reader.note(code, OWNER);
        default
    }
}

/// Reads the cells of one row and collects what is wrong with them.
pub struct RowReader<'a> {
    table: &'a Table,
    row: &'a Row,
    problems: Vec<ImportIssue>,
    notes: Vec<ImportIssue>,
}

impl<'a> RowReader<'a> {
    fn new(table: &'a Table, row: &'a Row) -> Self {
        let mut reader = Self {
            table,
            row,
            problems: Vec::new(),
            notes: Vec::new(),
        };
        if row.has_extra_cells {
            reader.problem(ImportIssue::new(ImportIssueCode::ExtraCells));
        }
        reader
    }

    pub fn cell(&self, column: &str) -> Option<&'a str> {
        self.table.cell(self.row, column)
    }

    /// An issue with `column`, repeating its cell.
    fn issue(&self, code: ImportIssueCode, column: &str) -> ImportIssue {
        ImportIssue {
            column: Some(self.table.header(column)),
            value: self.cell(column).map(shown),
            ..ImportIssue::new(code)
        }
    }

    fn problem(&mut self, issue: ImportIssue) {
        if self.problems.len() < ROW_PROBLEMS_MAX {
            self.problems.push(issue);
        }
    }

    /// Reports `column` as wrong in the way `code` says.
    pub fn refuse(&mut self, code: ImportIssueCode, column: &str) {
        let issue = self.issue(code, column);
        self.problem(issue);
    }

    /// Tells the member about `column` in the way `code` says. The row is still added.
    pub fn note(&mut self, code: ImportIssueCode, column: &str) {
        let issue = self.issue(code, column);
        self.notes.push(issue);
    }

    /// Reports `column` as wrong because `value`, one of its values, is.
    pub fn refuse_value(&mut self, code: ImportIssueCode, column: &str, value: &str) {
        let issue = ImportIssue {
            value: Some(shown(value)),
            ..self.issue(code, column)
        };
        self.problem(issue);
    }

    /// Reports `column` as over `limit` in the way `code` says.
    pub fn refuse_over(&mut self, code: ImportIssueCode, column: &str, limit: usize) {
        let issue = ImportIssue {
            value: None,
            limit: Some(limit),
            ..self.issue(code, column)
        };
        self.problem(issue);
    }

    /// Reports each blank column of `pair` whose other one is filled in.
    pub fn both_or_neither(&mut self, pair: [&str; 2]) {
        for (column, other) in [(pair[0], pair[1]), (pair[1], pair[0])] {
            if self.cell(column).is_some() && self.cell(other).is_none() {
                let issue = ImportIssue {
                    value: None,
                    other: Some(self.table.header(other)),
                    ..self.issue(ImportIssueCode::NeedsOther, column)
                };
                self.problem(issue);
            }
        }
    }

    pub fn optional_text(&mut self, column: &str, maximum: usize) -> Option<String> {
        let value = self.cell(column)?;
        if value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
        {
            self.refuse(ImportIssueCode::InvalidCharacters, column);
            return None;
        }
        if value.chars().count() > maximum {
            self.refuse_over(ImportIssueCode::TooLong, column, maximum);
            return None;
        }
        Some(value.to_owned())
    }

    pub fn text(&mut self, column: &str, maximum: usize) -> Option<String> {
        self.require(column)?;
        self.optional_text(column, maximum)
    }

    /// A record's name: one line of text.
    fn name(&mut self, column: &str, maximum: usize) -> Option<String> {
        self.require(column)?;
        self.optional_line(column, maximum)
    }

    /// Text without line breaks or tabs.
    pub fn optional_line(&mut self, column: &str, maximum: usize) -> Option<String> {
        let line = self.optional_text(column, maximum)?;
        if line.chars().any(char::is_control) {
            self.refuse(ImportIssueCode::InvalidCharacters, column);
            return None;
        }
        Some(line)
    }

    /// An email address: one line with a name and a domain around its only `@`.
    fn email(&mut self, column: &str) -> Option<String> {
        let email = self.text(column, EMAIL_MAX)?;
        let is_address = email.split_once('@').is_some_and(|(name, domain)| {
            !name.is_empty() && !domain.is_empty() && !domain.contains('@')
        }) && !email.chars().any(|c| c.is_whitespace() || c.is_control());
        if !is_address {
            self.refuse(ImportIssueCode::InvalidEmail, column);
            return None;
        }
        Some(email)
    }

    fn require(&mut self, column: &str) -> Option<&'a str> {
        let value = self.cell(column);
        if value.is_none() {
            self.refuse(ImportIssueCode::Required, column);
        }
        value
    }

    /// One of `choices`, by the name each has in a file. Case, spaces and hyphens do not count.
    pub fn optional_choice<T: Copy>(
        &mut self,
        column: &str,
        choices: &[(&'static str, T)],
    ) -> Option<T> {
        let value = choice_key(self.cell(column)?);
        let found = choices.iter().find(|(name, _)| *name == value);
        if found.is_none() {
            let issue = ImportIssue {
                allowed: choices.iter().map(|(name, _)| *name).collect(),
                ..self.issue(ImportIssueCode::NotAllowed, column)
            };
            self.problem(issue);
        }
        found.map(|(_, choice)| *choice)
    }

    pub fn choice<T: Copy>(&mut self, column: &str, choices: &[(&'static str, T)]) -> Option<T> {
        self.require(column)?;
        self.optional_choice(column, choices)
    }

    /// A date in one of [`DATE_FORMATS`], with its year in full.
    pub fn optional_date(&mut self, column: &str) -> Option<NaiveDate> {
        let value = self.cell(column)?;
        let date = DATE_FORMATS
            .iter()
            .find_map(|format| NaiveDate::parse_from_str(value, format).ok())
            .filter(|date| (1000..=9999).contains(&date.year()));
        if date.is_none() {
            self.refuse(ImportIssueCode::InvalidDate, column);
        }
        date
    }

    /// The values of a cell that holds a list, at most `maximum`.
    pub fn list(&mut self, column: &str, maximum: usize) -> Vec<&'a str> {
        let values: Vec<_> = self
            .cell(column)
            .into_iter()
            .flat_map(|value| value.split(LIST_SEPARATORS))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect();
        if values.len() > maximum {
            self.refuse_over(ImportIssueCode::TooMany, column, maximum);
            return Vec::new();
        }
        values
    }
}

/// The register an import writes to.
#[derive(Clone, Copy)]
pub enum Register {
    Risks,
    Vendors,
    Assets,
}

impl Register {
    /// Its table, whose records keep who created them and with which request.
    const fn table(self) -> &'static str {
        match self {
            Self::Risks => "program_risks",
            Self::Vendors => "vendors",
            Self::Assets => "assets",
        }
    }
}

/// The request IDs of the records one confirmed import adds. The colons keep them apart from the
/// IDs a client can send.
pub struct RequestIds {
    prefix: String,
}

impl RequestIds {
    pub fn of_line(&self, line: u32) -> String {
        format!("{}{line}", self.prefix)
    }
}

/// Whether the import is still to be written.
pub enum Begin {
    /// Write each new row under its ID.
    Write(RequestIds),
    /// This request was answered before and added this many records.
    Done(usize),
}

/// Starts writing an import: takes the workspace's turn, so two imports never add the same
/// record, and answers a repeated request from what it already added.
///
/// # Errors
///
/// Refuses a request of another session, and a request ID that imported another file.
pub async fn begin(
    connection: &mut PgConnection,
    member: &Member,
    register: Register,
    input: &ApplyRegisterImport,
) -> Result<Begin, AppError> {
    let request = input.request(member)?;
    access::lock_workspace(connection, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let of_this_request = format!("{}:", request.id);
    let ids = RequestIds {
        prefix: format!("{of_this_request}{}:", request.file_digest),
    };
    let (added, of_this_file) = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*), count(*) FILTER (WHERE starts_with(request_id, $4)) FROM {}
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND starts_with(request_id, $3)",
        register.table()
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&of_this_request)
    .bind(&ids.prefix)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if added != of_this_file {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    if added > 0 {
        return Ok(Begin::Done(usize::try_from(added).unwrap_or(usize::MAX)));
    }
    Ok(Begin::Write(ids))
}
