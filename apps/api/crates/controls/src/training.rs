//! Trainings (IAN-108): security awareness and any other training the team asks people to take.
//!
//! A program manager writes a training with inline text, a file, a link or a video,
//! how many days a newly assigned person has to complete it and, for a recurring training, after
//! how many months a completion lapses. They assign it to everyone in the people directory, to
//! groups of it or to single people. Each person's dated completion is recorded either by the
//! person themselves, from their own work list, or by a program manager, for example from a
//! certificate, with an optional reference. A wrong completion is withdrawn, never changed.
//!
//! Where each person stands (complete, due, overdue, excluded) is derived in one place, the
//! `training_person_status` view, which the People register and My work read too.
//!
//! Material can also be a file a program manager uploads: a PDF, slides, a Word document, an
//! image or a short MP4 video. It is stored in private document storage like evidence files, and
//! each assigned person downloads it from their own work list.
//!
//! A completion a program manager records can name one evidence document as its proof. Every
//! change (created, changed, archived, a completion recorded or withdrawn) adds a row to
//! `training_events`, which the training's detail lists newest first.
//!
//! A training can end with a few questions ([`questions`]). Then a person completes it by answering
//! them all right, and the completion names the version of the questions.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Extension, Json,
    body::Body,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::policies::audience::ensure_workspace_members_present_in_tx,
    errors,
    evidence_documents::{
        self, NamesDocuments, Received, names_as_seen_by, settings::DocumentLimits,
    },
    limits::{TEXT_MAX, TITLE_MAX},
    notices::{self, Change},
    offboarding,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id, validation,
};

pub mod questions;

use questions::{MyTrainingQuestion, TrainingQuestion, TrainingQuestionVersion};

/// The most trainings a workspace keeps active at once, and so the most the list returns.
pub const MAX_ACTIVE_TRAININGS: i64 = 200;
/// The most people one training's detail lists.
pub const MAX_TRAINING_PEOPLE: i64 = 2000;
/// The most groups and people one assignment names directly.
const MAX_TARGETS: usize = 500;
const URL_MAX: usize = 2048;
const REFERENCE_MAX: usize = 160;

/// The training's uploaded material file as JSON, or null; `training` names the trainings row.
macro_rules! material_file_sql {
    () => {
        "(SELECT jsonb_build_object(
             'id', material.id::text, 'fileName', material.file_name,
             'sizeBytes', material.size_bytes, 'contentType', material.content_type,
             'uploadedAt', material.uploaded_at)
          FROM training_material_files material
          WHERE (material.workspace_id, material.id)
                = (training.workspace_id, training.material_file_id))"
    };
}

/// Where a training's material is. For text, description holds the required lesson.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum TrainingMaterialKind {
    /// A page, a document or a course the team hosts.
    Link,
    /// A video the team hosts.
    Video,
    /// A file uploaded here: a PDF, slides, a Word document, an image or a short MP4 video.
    File,
    /// The description contains the full lesson.
    Text,
}

/// A training material file stored in private document storage.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema, PartialEq, Eq, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct TrainingMaterialFile {
    pub id: String,
    pub file_name: String,
    pub size_bytes: i64,
    pub content_type: String,
    pub uploaded_at: DateTime<Utc>,
}

/// Where one person stands on one training today (UTC).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum TrainingState {
    /// Completed, and the completion has not lapsed.
    Complete,
    /// Not completed (or lapsed), and the due date has not passed.
    Due,
    /// The due date has passed.
    Overdue,
    /// Taken out of every count by an active directory exclusion.
    Excluded,
}

/// A group of the people directory a training is assigned to.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrainingGroupTarget {
    pub id: String,
    pub name: String,
}

/// A person of the people directory a training is assigned to by name.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrainingPersonTarget {
    pub id: String,
    pub display_name: String,
}

/// Who a training is assigned to.
#[derive(Clone, Debug, Default, Deserialize, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrainingAudience {
    /// Every active person of the directory except outside reviewers and testers.
    pub everyone: bool,
    pub groups: Vec<TrainingGroupTarget>,
    pub people: Vec<TrainingPersonTarget>,
}

/// How many assigned people stand where.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, ToSchema, PartialEq, Eq, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct TrainingCounts {
    /// Active people the training is assigned to, excluded ones included.
    pub assigned: i64,
    pub complete: i64,
    pub due: i64,
    pub overdue: i64,
    pub excluded: i64,
}

/// One training with who it is assigned to and where they stand.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Training {
    pub id: String,
    pub title: String,
    #[schema(required = true)]
    pub description: Option<String>,
    pub material_kind: TrainingMaterialKind,
    /// The material's address; null for files and inline text.
    #[schema(required = true)]
    pub material_url: Option<String>,
    /// The uploaded material; null unless the material is a file.
    #[schema(required = true)]
    pub material_file: Option<TrainingMaterialFile>,
    /// Days a newly assigned person has to complete it.
    pub due_days: i32,
    /// Months after a completion when it lapses and is due again; null when completed once.
    #[schema(required = true)]
    pub renewal_months: Option<i32>,
    pub created_by: PersonRef,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub audience: TrainingAudience,
    pub counts: TrainingCounts,
    /// The version of the questions people answer at the end; null when it asks none.
    #[schema(required = true)]
    pub question_version: Option<i32>,
}

impl Training {
    /// Whether nothing a member can set differs, the questions aside.
    fn reads_like(&self, other: &Self) -> bool {
        self.title == other.title
            && self.description == other.description
            && self.material_kind == other.material_kind
            && self.material_url == other.material_url
            && self.material_file == other.material_file
            && self.due_days == other.due_days
            && self.renewal_months == other.renewal_months
            && self.audience == other.audience
    }
}

impl NamesPeople for Training {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.created_by]
    }
}

/// The trainings of the workspace, newest first.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingList {
    pub access: Member,
    pub trainings: Vec<Training>,
    pub unmatched: Vec<crate::people_register::UnmatchedTraining>,
    pub page_size: i64,
    /// What a material file may be; null when private document storage is not set up, so only
    /// links and video addresses can be used.
    #[schema(required = true)]
    pub file_limits: Option<DocumentLimits>,
}

/// The evidence document a completion names as its proof.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingProof {
    pub id: String,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub title: Option<String>,
}

impl NamesDocuments for TrainingPersonStatus {
    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        self.completion
            .iter_mut()
            .filter_map(|completion| completion.document.as_mut())
            .map(|document| &mut document.title)
            .collect()
    }
}

/// What happened to a training.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, ToSchema, sqlx::Type, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum TrainingEventKind {
    Created,
    Changed,
    /// Its questions became another version, or were removed.
    QuestionsChanged,
    Archived,
    CompletionRecorded,
    /// The person answered every question right on a day that already had a completion of theirs.
    QuestionsPassed,
    /// A proof document was added to a completion that had none.
    CompletionProofAdded,
    CompletionWithdrawn,
}

/// One entry of a training's activity.
#[derive(Clone, Debug, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct TrainingEvent {
    pub id: String,
    pub kind: TrainingEventKind,
    /// Who did it.
    #[sqlx(json)]
    pub by: PersonRef,
    /// Whose completion it was; null for a change to the training itself.
    #[schema(required = true)]
    pub person_name: Option<String>,
    /// The version of the questions that was passed or that the training asks since; null when the
    /// questions were removed or have no part in it.
    #[schema(required = true)]
    pub question_version: Option<i32>,
    pub occurred_at: DateTime<Utc>,
}

impl NamesPeople for TrainingEvent {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.by]
    }
}

/// The most activity entries a training's detail lists.
const MAX_TRAINING_EVENTS: i64 = 50;

/// A recorded completion.
#[derive(Clone, Debug, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct TrainingCompletion {
    pub id: String,
    pub completed_on: NaiveDate,
    #[schema(required = true)]
    pub reference: Option<String>,
    /// Recorded by the person themselves.
    pub self_attested: bool,
    #[sqlx(json)]
    pub recorded_by: PersonRef,
    pub recorded_at: DateTime<Utc>,
    /// The evidence document recorded as proof.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub document: Option<TrainingProof>,
    /// The version of the training's questions the person answered, every answer right; null when
    /// none were answered here.
    #[schema(required = true)]
    pub question_version: Option<i32>,
}

/// One assigned person of a training.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingPersonStatus {
    /// The directory person's ID.
    pub person_id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
    pub state: TrainingState,
    pub assigned_on: NaiveDate,
    /// When it is due: the renewal date while a completion stands.
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    /// Their latest standing completion.
    #[schema(required = true)]
    pub completion: Option<TrainingCompletion>,
}

impl NamesPeople for TrainingPersonStatus {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.completion
            .iter_mut()
            .map(|completion| &mut completion.recorded_by)
            .collect()
    }
}

/// One training with every assigned person, most urgent first.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingDetail {
    pub access: Member,
    pub training: Training,
    pub people: Vec<TrainingPersonStatus>,
    /// The latest changes to the training and its completions, newest first, up to 50.
    pub activity: Vec<TrainingEvent>,
    /// Every version of the questions with the right answers, newest first.
    pub question_versions: Vec<TrainingQuestionVersion>,
}

/// A training assigned to the signed-in member.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyTraining {
    pub id: String,
    pub title: String,
    #[schema(required = true)]
    pub description: Option<String>,
    pub material_kind: TrainingMaterialKind,
    #[schema(required = true)]
    pub material_url: Option<String>,
    /// The uploaded material, downloaded from `/api/trainings/{id}/material`.
    #[schema(required = true)]
    pub material_file: Option<TrainingMaterialFile>,
    #[schema(required = true)]
    pub renewal_months: Option<i32>,
    pub state: TrainingState,
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    #[schema(required = true)]
    pub completed_on: Option<NaiveDate>,
    /// Names the questions when answering them; null when the training asks none.
    #[schema(required = true)]
    pub question_version: Option<i32>,
    /// The questions to answer with `answerMyTraining`, without the right answers.
    pub questions: Vec<MyTrainingQuestion>,
}

/// The trainings assigned to the signed-in member: open ones first, by due date.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyTrainingList {
    pub access: Member,
    pub trainings: Vec<MyTraining>,
}

/// Who to assign a training to.
#[derive(Clone, Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrainingAudienceInput {
    #[serde(default)]
    pub everyone: bool,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub person_ids: Vec<String>,
}

/// A new training.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateTraining {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub title: String,
    #[serde(default)]
    #[schema(required = false)]
    pub description: Option<String>,
    pub material_kind: TrainingMaterialKind,
    /// An `https://` (or `http://`) address of the material; leave out for files and inline text.
    #[serde(default)]
    #[schema(required = false)]
    pub material_url: Option<String>,
    /// A file stored with `uploadTrainingMaterial`, for the `file` kind only.
    #[serde(default)]
    #[schema(required = false)]
    pub material_file_id: Option<String>,
    /// 1 to 365.
    pub due_days: i32,
    /// 1 to 60; leave out for a training completed once.
    #[serde(default)]
    #[schema(required = false)]
    pub renewal_months: Option<i32>,
    pub audience: TrainingAudienceInput,
    /// Up to 10 questions to answer at the end.
    #[serde(default)]
    pub questions: Vec<TrainingQuestion>,
}

/// A training's new fields and audience, replacing the old ones.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateTraining {
    pub workspace_id: String,
    pub member_id: String,
    pub title: String,
    #[serde(default)]
    #[schema(required = false)]
    pub description: Option<String>,
    pub material_kind: TrainingMaterialKind,
    #[serde(default)]
    #[schema(required = false)]
    pub material_url: Option<String>,
    #[serde(default)]
    #[schema(required = false)]
    pub material_file_id: Option<String>,
    pub due_days: i32,
    #[serde(default)]
    #[schema(required = false)]
    pub renewal_months: Option<i32>,
    pub audience: TrainingAudienceInput,
    /// Up to 10 questions to answer at the end, replacing the old ones; an empty list removes them.
    /// Left out, the training keeps its questions.
    #[serde(default)]
    #[schema(required = false)]
    pub questions: Option<Vec<TrainingQuestion>>,
    /// `updatedAt` of the training as it was read. An older one is refused with 409, so a save never
    /// replaces a change its author did not see.
    #[serde(default)]
    #[schema(required = true, value_type = DateTime<Utc>)]
    pub expected_updated_at: Option<DateTime<Utc>>,
}

/// Binds a request to the signed-in member.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrainingActor {
    pub workspace_id: String,
    pub member_id: String,
}

/// A completion a program manager records for an assigned person.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordTrainingCompletion {
    pub workspace_id: String,
    pub member_id: String,
    /// The directory person who completed it.
    pub person_id: String,
    /// The day it was completed (UTC), not in the future.
    pub completed_on: NaiveDate,
    /// A certificate number or another reference, up to 160 characters.
    #[serde(default)]
    #[schema(required = false)]
    pub reference: Option<String>,
    /// An evidence document of the workspace that proves it, for example an uploaded certificate.
    #[serde(default)]
    #[schema(required = false)]
    pub document_id: Option<String>,
}

/// The signed-in member's own completion.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteMyTraining {
    pub workspace_id: String,
    pub member_id: String,
    /// The day it was completed (UTC), not in the future; today when left out.
    #[serde(default)]
    #[schema(required = false)]
    pub completed_on: Option<NaiveDate>,
}

/// The completion recorded, and where the person now stands.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrainingCompletionRecorded {
    pub access: Member,
    pub person: TrainingPersonStatus,
}

fn bound_to_session(workspace_id: &str, member_id: &str, member: &Member) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

fn optional_text(value: Option<&str>, maximum: usize) -> Result<Option<String>, AppError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => validation::single_line_text(text, maximum)
            .map(Some)
            .ok_or_else(errors::invalid),
    }
}

/// An absolute `http` or `https` address with a host and no credentials, as written.
fn material_url(value: &str) -> Result<String, AppError> {
    let value = value.trim();
    if value.is_empty() || value.len() > URL_MAX || value.chars().any(char::is_whitespace) {
        return Err(errors::invalid_code(ErrorCode::TrainingMaterialUrlInvalid));
    }
    let parsed = url::Url::parse(value)
        .map_err(|_| errors::invalid_code(ErrorCode::TrainingMaterialUrlInvalid))?;
    let scheme_ok = matches!(parsed.scheme(), "https" | "http");
    let lower = value.to_ascii_lowercase();
    let after_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"));
    if !scheme_ok
        || after_scheme.is_none_or(|rest| rest.is_empty() || rest.starts_with('/'))
        || parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(errors::invalid_code(ErrorCode::TrainingMaterialUrlInvalid));
    }
    Ok(value.to_owned())
}

struct ValidTraining {
    title: String,
    description: Option<String>,
    material_kind: TrainingMaterialKind,
    material_url: Option<String>,
    material_file_id: Option<i64>,
    due_days: i32,
    renewal_months: Option<i32>,
    everyone: bool,
    group_ids: BTreeSet<i64>,
    person_ids: BTreeSet<i64>,
}

#[allow(clippy::too_many_arguments)]
fn validate_training(
    title: &str,
    description: Option<&str>,
    material_kind: TrainingMaterialKind,
    url: Option<&str>,
    file_id: Option<&str>,
    due_days: i32,
    renewal_months: Option<i32>,
    audience: &TrainingAudienceInput,
) -> Result<ValidTraining, AppError> {
    let title = validation::single_line_text(title, TITLE_MAX).ok_or_else(errors::invalid)?;
    let description = match description.map(str::trim) {
        None | Some("") => None,
        Some(text) => Some(validation::multiline_text(
            text,
            TEXT_MAX,
            ErrorCode::InvalidRequest,
        )?),
    };
    if !(1..=365).contains(&due_days)
        || renewal_months.is_some_and(|months| !(1..=60).contains(&months))
    {
        return Err(errors::invalid());
    }
    if audience.group_ids.len() > MAX_TARGETS || audience.person_ids.len() > MAX_TARGETS {
        return Err(errors::invalid());
    }
    let group_ids = audience
        .group_ids
        .iter()
        .map(|id| validation::positive_id(id))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let person_ids = audience
        .person_ids
        .iter()
        .map(|id| validation::positive_id(id))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if !audience.everyone && group_ids.is_empty() && person_ids.is_empty() {
        return Err(errors::invalid_code(ErrorCode::TrainingAudienceEmpty));
    }
    let url = url.map(str::trim).filter(|url| !url.is_empty());
    let (material_url, material_file_id) = match (material_kind, url, file_id) {
        (TrainingMaterialKind::Text, None, None) if description.is_some() => (None, None),
        (TrainingMaterialKind::Text, _, _) => return Err(errors::invalid()),
        (TrainingMaterialKind::File, None, Some(file)) => (
            None,
            Some(
                validation::positive_id(file)
                    .map_err(|_| errors::invalid_code(ErrorCode::TrainingMaterialFileUnknown))?,
            ),
        ),
        (TrainingMaterialKind::File, _, _) => {
            return Err(errors::invalid_code(ErrorCode::TrainingMaterialFileUnknown));
        }
        (_, url, None) => (Some(material_url(url.unwrap_or_default())?), None),
        (_, _, Some(_)) => return Err(errors::invalid()),
    };
    Ok(ValidTraining {
        title,
        description,
        material_kind,
        material_url,
        material_file_id,
        due_days,
        renewal_months,
        everyone: audience.everyone,
        group_ids,
        person_ids,
    })
}

#[derive(FromRow)]
struct TrainingRow {
    id: i64,
    title: String,
    description: Option<String>,
    material_kind: TrainingMaterialKind,
    material_url: Option<String>,
    #[sqlx(json(nullable))]
    material_file: Option<TrainingMaterialFile>,
    due_days: i32,
    renewal_months: Option<i32>,
    #[sqlx(json)]
    created_by: PersonRef,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    assigned: i64,
    complete: i64,
    due: i64,
    overdue: i64,
    excluded: i64,
    question_version: Option<i32>,
}

const TRAINING_SELECT: &str = concat!(
    "SELECT training.id, training.title, training.description, training.material_kind,
            training.material_url, ",
    material_file_sql!(),
    " AS material_file, training.due_days, training.renewal_months, ",
    person_sql!("training.workspace_id", "training.created_by_member_id"),
    " AS created_by,
            training.created_at, training.updated_at, training.question_version,
            counts.assigned, counts.complete, counts.due, counts.overdue, counts.excluded
     FROM trainings training
     CROSS JOIN LATERAL (
         SELECT count(*) AS assigned,
                count(*) FILTER (WHERE status.state = 'complete') AS complete,
                count(*) FILTER (WHERE status.state = 'due') AS due,
                count(*) FILTER (WHERE status.state = 'overdue') AS overdue,
                count(*) FILTER (WHERE status.state = 'excluded') AS excluded
         FROM training_person_status status
         WHERE (status.workspace_id, status.training_id) = (training.workspace_id, training.id)
     ) counts
     WHERE training.workspace_id = $1 AND training.archived_at IS NULL"
);

#[derive(FromRow)]
struct TargetRow {
    training_id: i64,
    target_kind: String,
    target_id: Option<i64>,
    name: Option<String>,
}

async fn audiences(
    connection: &mut PgConnection,
    workspace_id: &str,
    trainings: &[i64],
) -> Result<BTreeMap<i64, TrainingAudience>, AppError> {
    let rows = sqlx::query_as::<_, TargetRow>(
        "SELECT target.training_id,
                target.target_kind,
                COALESCE(target.group_id, target.person_id) AS target_id,
                COALESCE(grp.name, person.display_name) AS name
         FROM training_audience target
         LEFT JOIN policy_audience_groups grp
           ON (grp.workspace_id, grp.id) = (target.workspace_id, target.group_id)
         LEFT JOIN policy_directory_people person
           ON (person.workspace_id, person.id) = (target.workspace_id, target.person_id)
         WHERE target.workspace_id = $1
           AND target.training_id = ANY($2)
           AND target.removed_at IS NULL
         ORDER BY target.training_id, lower(COALESCE(grp.name, person.display_name, '')), target.id",
    )
    .bind(workspace_id)
    .bind(trainings)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut by_training: BTreeMap<i64, TrainingAudience> = BTreeMap::new();
    for row in rows {
        let audience = by_training.entry(row.training_id).or_default();
        match (row.target_kind.as_str(), row.target_id, row.name) {
            ("everyone", _, _) => audience.everyone = true,
            ("group", Some(id), Some(name)) => audience.groups.push(TrainingGroupTarget {
                id: id.to_string(),
                name,
            }),
            ("person", Some(id), Some(display_name)) => {
                audience.people.push(TrainingPersonTarget {
                    id: id.to_string(),
                    display_name,
                });
            }
            _ => {}
        }
    }
    Ok(by_training)
}

async fn read_trainings(
    connection: &mut PgConnection,
    member: &Member,
    only: Option<i64>,
) -> Result<Vec<Training>, AppError> {
    let rows = sqlx::query_as::<_, TrainingRow>(sqlx::AssertSqlSafe(format!(
        "{TRAINING_SELECT}
           AND ($2::bigint IS NULL OR training.id = $2)
         ORDER BY training.id DESC
         LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(only)
    .bind(MAX_ACTIVE_TRAININGS)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let ids = rows.iter().map(|row| row.id).collect::<Vec<_>>();
    let mut audiences = audiences(connection, &member.workspace_id, &ids).await?;
    let mut trainings = rows
        .into_iter()
        .map(|row| Training {
            id: row.id.to_string(),
            title: row.title,
            description: row.description,
            material_kind: row.material_kind,
            material_url: row.material_url,
            material_file: row.material_file,
            due_days: row.due_days,
            renewal_months: row.renewal_months,
            created_by: row.created_by,
            created_at: row.created_at,
            updated_at: row.updated_at,
            audience: audiences.remove(&row.id).unwrap_or_default(),
            counts: TrainingCounts {
                assigned: row.assigned,
                complete: row.complete,
                due: row.due,
                overdue: row.overdue,
                excluded: row.excluded,
            },
            question_version: row.question_version,
        })
        .collect::<Vec<_>>();
    people::as_seen_by(member.role, &mut trainings);
    Ok(trainings)
}

async fn read_training(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Training, AppError> {
    read_trainings(connection, member, Some(id))
        .await?
        .into_iter()
        .next()
        .ok_or_else(errors::not_found)
}

#[derive(FromRow)]
struct StatusRow {
    person_id: i64,
    display_name: String,
    email: Option<String>,
    state: TrainingState,
    assigned_on: NaiveDate,
    due_on: Option<NaiveDate>,
    completion_id: Option<i64>,
    completed_on: Option<NaiveDate>,
    reference: Option<String>,
    self_attested: Option<bool>,
    #[sqlx(json(nullable))]
    recorded_by: Option<PersonRef>,
    recorded_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    document: Option<TrainingProof>,
    question_version: Option<i32>,
}

impl From<StatusRow> for TrainingPersonStatus {
    fn from(row: StatusRow) -> Self {
        let completion = match (
            row.completion_id,
            row.completed_on,
            row.self_attested,
            row.recorded_by,
            row.recorded_at,
        ) {
            (Some(id), Some(completed_on), Some(self_attested), Some(recorded_by), Some(at)) => {
                Some(TrainingCompletion {
                    id: id.to_string(),
                    completed_on,
                    reference: row.reference,
                    self_attested,
                    recorded_by,
                    recorded_at: at,
                    document: row.document,
                    question_version: row.question_version,
                })
            }
            _ => None,
        };
        Self {
            person_id: row.person_id.to_string(),
            display_name: row.display_name,
            email: row.email,
            state: row.state,
            assigned_on: row.assigned_on,
            due_on: row.due_on,
            completion,
        }
    }
}

const STATUS_SELECT: &str = concat!(
    "SELECT status.person_id, person.display_name, person.email, status.state,
            status.assigned_on, status.due_on,
            completion.id AS completion_id, completion.completed_on, completion.reference,
            completion.self_attested, completion.question_version, ",
    person_sql!(
        "completion.workspace_id",
        "completion.recorded_by_member_id"
    ),
    " AS recorded_by, completion.recorded_at,
            (SELECT jsonb_build_object('id', document.id::text, 'title', document.title)
             FROM evidence_documents document
             WHERE (document.workspace_id, document.id)
                   = (completion.workspace_id, completion.document_id)) AS document
     FROM training_person_status status
     JOIN policy_directory_people person
       ON (person.workspace_id, person.id) = (status.workspace_id, status.person_id)
     LEFT JOIN LATERAL (
         SELECT done.id, done.workspace_id, done.completed_on, done.reference, done.self_attested,
                done.recorded_by_member_id, done.recorded_at, done.document_id,
                done.question_version
         FROM training_completions done
         WHERE (done.workspace_id, done.training_id, done.person_id)
               = (status.workspace_id, status.training_id, status.person_id)
           AND done.withdrawn_at IS NULL
         ORDER BY done.completed_on DESC, done.id DESC
         LIMIT 1
     ) completion ON true
     WHERE status.workspace_id = $1 AND status.training_id = $2"
);

/// Overdue first, then due by date, then excluded, then complete; then by name.
const STATUS_ORDER: &str = " ORDER BY CASE status.state WHEN 'overdue' THEN 0 WHEN 'due' THEN 1
                                   WHEN 'excluded' THEN 2 ELSE 3 END,
                              status.due_on NULLS LAST, lower(person.display_name), status.person_id";

async fn read_people(
    connection: &mut PgConnection,
    member: &Member,
    training: i64,
) -> Result<Vec<TrainingPersonStatus>, AppError> {
    let mut people = sqlx::query_as::<_, StatusRow>(sqlx::AssertSqlSafe(format!(
        "{STATUS_SELECT}{STATUS_ORDER} LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(training)
    .bind(MAX_TRAINING_PEOPLE)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(TrainingPersonStatus::from)
    .collect::<Vec<_>>();
    people::as_seen_by(member.role, &mut people);
    names_as_seen_by(member, &mut people);
    Ok(people)
}

async fn read_person(
    connection: &mut PgConnection,
    member: &Member,
    training: i64,
    person: i64,
) -> Result<Option<TrainingPersonStatus>, AppError> {
    let mut row = sqlx::query_as::<_, StatusRow>(sqlx::AssertSqlSafe(format!(
        "{STATUS_SELECT} AND status.person_id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(training)
    .bind(person)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(TrainingPersonStatus::from);
    people::as_seen_by(member.role, row.iter_mut());
    names_as_seen_by(member, row.iter_mut());
    Ok(row)
}

/// Holds the training row until the transaction ends. Not found when it is missing, archived or
/// in another workspace.
async fn lock_training(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<DateTime<Utc>, AppError> {
    sqlx::query_scalar(
        "SELECT updated_at FROM trainings
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)
}

/// Where a change can assign trainings: one training's audience, or what some people belong to.
#[derive(Clone, Copy)]
pub(crate) enum AssignedIn<'a> {
    Training(i64),
    People(&'a [i64]),
}

/// A training and the member it is assigned to.
pub(crate) type Assigned = BTreeSet<(i64, String)>;

const ASSIGNED_SELECT: &str = "SELECT status.training_id, person.member_id, training.title
     FROM training_person_status status
     JOIN trainings training
       ON (training.workspace_id, training.id) = (status.workspace_id, status.training_id)
     JOIN policy_directory_people person
       ON (person.workspace_id, person.id) = (status.workspace_id, status.person_id)
     WHERE status.workspace_id = $1 AND person.member_id IS NOT NULL
       AND ($2::bigint IS NULL OR status.training_id = $2)
       AND ($3::bigint[] IS NULL OR status.person_id = ANY($3))";

async fn read_assigned(
    connection: &mut PgConnection,
    workspace_id: &str,
    within: AssignedIn<'_>,
    filter: &str,
) -> Result<Vec<(i64, String, String)>, AppError> {
    let (training, people) = match within {
        AssignedIn::Training(id) => (Some(id), None),
        AssignedIn::People(ids) => (None, Some(ids)),
    };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{ASSIGNED_SELECT}{filter} ORDER BY status.training_id, person.member_id"
    )))
    .bind(workspace_id)
    .bind(training)
    .bind(people)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Who has which training now, to compare with after a change.
pub(crate) async fn assigned(
    connection: &mut PgConnection,
    workspace_id: &str,
    within: AssignedIn<'_>,
) -> Result<Assigned, AppError> {
    Ok(read_assigned(connection, workspace_id, within, "")
        .await?
        .into_iter()
        .map(|(training, member, _)| (training, member))
        .collect())
}

/// Tells members about the trainings a change assigned to them that they have to complete: those they
/// did not have `before`.
pub(crate) async fn tell_assigned(
    connection: &mut PgConnection,
    member: &Member,
    within: AssignedIn<'_>,
    before: &Assigned,
) -> Result<(), AppError> {
    let mut by_training: BTreeMap<i64, (String, Vec<String>)> = BTreeMap::new();
    for (training, assignee, title) in read_assigned(
        connection,
        &member.workspace_id,
        within,
        " AND status.state IN ('due', 'overdue')",
    )
    .await?
    {
        let key = (training, assignee);
        if !before.contains(&key) {
            by_training
                .entry(training)
                .or_insert_with(|| (title, Vec::new()))
                .1
                .push(key.1);
        }
    }
    for (training, (title, members)) in by_training {
        notices::assigned_to_all(
            connection,
            Change {
                workspace: &member.workspace_id,
                actor: Some(&member.member_id),
                kind: "training",
                id: &training.to_string(),
                title: &title,
                link: &format!("/my-work?peek=training%3A{training}"),
            },
            members,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

/// Refuses groups or people that are not this workspace's (active groups, any person).
async fn check_targets(
    connection: &mut PgConnection,
    workspace_id: &str,
    valid: &ValidTraining,
) -> Result<(), AppError> {
    let groups = valid.group_ids.iter().copied().collect::<Vec<_>>();
    let people = valid.person_ids.iter().copied().collect::<Vec<_>>();
    let (found_groups, found_people) = sqlx::query_as::<_, (i64, i64)>(
        "SELECT (SELECT count(*) FROM policy_audience_groups
                 WHERE workspace_id = $1 AND id = ANY($2) AND archived_at IS NULL),
                (SELECT count(*) FROM policy_directory_people
                 WHERE workspace_id = $1 AND id = ANY($3))",
    )
    .bind(workspace_id)
    .bind(&groups)
    .bind(&people)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if found_groups != groups.len() as i64 || found_people != people.len() as i64 {
        return Err(errors::invalid_code(ErrorCode::TrainingAudienceUnknown));
    }
    Ok(())
}

/// Makes the training's active targets exactly the ones in `valid`, keeping unchanged ones (and
/// so their assignment dates) and closing removed ones.
async fn replace_audience(
    connection: &mut PgConnection,
    member: &Member,
    training: i64,
    valid: &ValidTraining,
) -> Result<(), AppError> {
    let groups = valid.group_ids.iter().copied().collect::<Vec<_>>();
    let people = valid.person_ids.iter().copied().collect::<Vec<_>>();
    sqlx::query(
        "UPDATE training_audience
         SET removed_at = statement_timestamp(), removed_by_member_id = $3
         WHERE workspace_id = $1 AND training_id = $2 AND removed_at IS NULL
           AND NOT (
               (target_kind = 'everyone' AND $4)
               OR (target_kind = 'group' AND group_id = ANY($5))
               OR (target_kind = 'person' AND person_id = ANY($6))
           )",
    )
    .bind(&member.workspace_id)
    .bind(training)
    .bind(&member.member_id)
    .bind(valid.everyone)
    .bind(&groups)
    .bind(&people)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO training_audience
             (workspace_id, training_id, target_kind, group_id, person_id, added_by_member_id)
         SELECT $1, $2, 'everyone', NULL::bigint, NULL::bigint, $3 WHERE $4
         UNION ALL
         SELECT $1, $2, 'group', group_id, NULL::bigint, $3 FROM unnest($5::bigint[]) AS group_id
         UNION ALL
         SELECT $1, $2, 'person', NULL::bigint, person_id, $3 FROM unnest($6::bigint[]) AS person_id
         ON CONFLICT DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(training)
    .bind(&member.member_id)
    .bind(valid.everyone)
    .bind(&groups)
    .bind(&people)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Refuses a material file that is not this workspace's.
async fn check_material_file(
    connection: &mut PgConnection,
    workspace_id: &str,
    file: Option<i64>,
) -> Result<(), AppError> {
    let Some(file) = file else {
        return Ok(());
    };
    let found = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM training_material_files WHERE workspace_id = $1 AND id = $2)",
    )
    .bind(workspace_id)
    .bind(file)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if found {
        Ok(())
    } else {
        Err(errors::invalid_code(ErrorCode::TrainingMaterialFileUnknown))
    }
}

fn not_after_today(date: NaiveDate) -> Result<NaiveDate, AppError> {
    let today = Utc::now().date_naive();
    if date > today || date < NaiveDate::from_ymd_opt(2000, 1, 1).unwrap_or(date) {
        return Err(errors::invalid_code(
            ErrorCode::TrainingCompletionDateInvalid,
        ));
    }
    Ok(date)
}

/// A completion to record.
struct NewCompletion<'a> {
    completed_on: NaiveDate,
    reference: Option<&'a str>,
    document: Option<i64>,
    self_attested: bool,
    question_version: Option<i32>,
}

async fn insert_completion(
    connection: &mut PgConnection,
    member: &Member,
    training: i64,
    person: i64,
    completion: NewCompletion<'_>,
) -> Result<(), AppError> {
    let NewCompletion {
        completed_on,
        reference,
        document,
        self_attested,
        question_version,
    } = completion;
    let inserted = sqlx::query(
        "INSERT INTO training_completions
             (workspace_id, training_id, person_id, completed_on, reference, self_attested,
              recorded_by_member_id, document_id, question_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (workspace_id, training_id, person_id, completed_on)
             WHERE withdrawn_at IS NULL
         DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(training)
    .bind(person)
    .bind(completed_on)
    .bind(reference)
    .bind(self_attested)
    .bind(&member.member_id)
    .bind(document)
    .bind(question_version)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    if inserted.rows_affected() > 0 {
        record_event(
            connection,
            member,
            training,
            TrainingEventKind::CompletionRecorded,
            Some(person),
            question_version,
        )
        .await?;
    } else if let Some(version) = question_version {
        // A completion of that day already stands, for example one that somebody else recorded. It
        // keeps what it says and names the version that was passed.
        let named = sqlx::query(
            "UPDATE training_completions SET question_version = $5
             WHERE workspace_id = $1 AND training_id = $2 AND person_id = $3 AND completed_on = $4
               AND withdrawn_at IS NULL AND question_version IS DISTINCT FROM $5",
        )
        .bind(&member.workspace_id)
        .bind(training)
        .bind(person)
        .bind(completed_on)
        .bind(version)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        if named.rows_affected() > 0 {
            record_event(
                connection,
                member,
                training,
                TrainingEventKind::QuestionsPassed,
                Some(person),
                Some(version),
            )
            .await?;
        }
    } else if let Some(document) = document {
        // A completion of that day already stands. Its proof is added when it has none, with an
        // entry in the activity; the same proof again changes nothing, and another proof is
        // refused, so a file is never dropped without a word.
        let (completion, held) = sqlx::query_as::<_, (i64, Option<i64>)>(
            "SELECT id, document_id FROM training_completions
             WHERE workspace_id = $1 AND training_id = $2 AND person_id = $3 AND completed_on = $4
               AND withdrawn_at IS NULL
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(training)
        .bind(person)
        .bind(completed_on)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        match held {
            Some(held) if held == document => {}
            Some(_) => return Err(errors::conflict(ErrorCode::TrainingCompletionExists)),
            None => {
                sqlx::query(
                    "UPDATE training_completions SET document_id = $3
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&member.workspace_id)
                .bind(completion)
                .bind(document)
                .execute(&mut *connection)
                .await
                .map_err(errors::database_unavailable)?;
                record_event(
                    connection,
                    member,
                    training,
                    TrainingEventKind::CompletionProofAdded,
                    Some(person),
                    None,
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// Adds one entry to the training's activity, in the caller's transaction.
async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    training: i64,
    kind: TrainingEventKind,
    person: Option<i64>,
    question_version: Option<i32>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO training_events
             (workspace_id, training_id, kind, member_id, person_id, question_version)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&member.workspace_id)
    .bind(training)
    .bind(kind)
    .bind(&member.member_id)
    .bind(person)
    .bind(question_version)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

async fn read_activity(
    connection: &mut PgConnection,
    member: &Member,
    training: i64,
) -> Result<Vec<TrainingEvent>, AppError> {
    let mut events = sqlx::query_as::<_, TrainingEvent>(concat!(
        "SELECT event.id::text AS id, event.kind, ",
        person_sql!("event.workspace_id", "event.member_id"),
        " AS by, person.display_name AS person_name, event.question_version,
                event.occurred_at
         FROM training_events event
         LEFT JOIN policy_directory_people person
           ON (person.workspace_id, person.id) = (event.workspace_id, event.person_id)
         WHERE event.workspace_id = $1 AND event.training_id = $2
         ORDER BY event.id DESC LIMIT $3"
    ))
    .bind(&member.workspace_id)
    .bind(training)
    .bind(MAX_TRAINING_EVENTS)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut events);
    Ok(events)
}

/// The training as program management reads it.
async fn read_detail(
    connection: &mut PgConnection,
    member: Member,
    id: i64,
) -> Result<TrainingDetail, AppError> {
    Ok(TrainingDetail {
        training: read_training(connection, &member, id).await?,
        people: read_people(connection, &member, id).await?,
        activity: read_activity(connection, &member, id).await?,
        question_versions: questions::versions(connection, &member.workspace_id, id).await?,
        access: member,
    })
}

#[utoipa::path(
    get,
    path = "/api/program/trainings",
    operation_id = "listTrainings",
    responses(
        (status = 200, description = "Active trainings, newest first, with who they are assigned to and where those people stand", body = TrainingList),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Trainings could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    headers: HeaderMap,
) -> Result<Json<TrainingList>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let trainings = read_trainings(&mut tx, &member, None).await?;
    let unmatched =
        crate::people_register::unmatched_training(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TrainingList {
        unmatched,
        page_size: crate::people_register::PAGE_SIZE,
        access: member,
        trainings,
        file_limits: evidence_documents::offered(&state, limits)
            .map(|limits| limits.for_training()),
    }))
}

#[utoipa::path(
    get,
    path = "/api/program/trainings/{id}",
    operation_id = "readTraining",
    params(("id" = String, Path, description = "Training ID")),
    responses(
        (status = 200, description = "The training with every assigned person, most urgent first", body = TrainingDetail),
        (status = 400, description = "Invalid training ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Training unavailable in this scope", body = ApiError),
        (status = 500, description = "Training could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<TrainingDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let detail = read_detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post,
    path = "/api/program/trainings",
    operation_id = "createTraining",
    request_body = CreateTraining,
    responses(
        (status = 200, description = "The training this requestId already created", body = TrainingDetail),
        (status = 201, description = "Training created and assigned", body = TrainingDetail),
        (status = 400, description = "Invalid training: a title, a lesson, file or valid material address (training_material_url_invalid), a due window of 1 to 365 days, a renewal of 1 to 60 months, at least one target (training_audience_empty) from this workspace (training_audience_unknown), and at most 10 questions of 2 to 5 different options with one right answer (training_questions_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "An active training has this title, the workspace already has the most active trainings it may keep (training_limit), or requestId was used for another training", body = ApiError),
        (status = 500, description = "Training could not be saved", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateTraining>, JsonRejection>,
) -> Result<(StatusCode, Json<TrainingDetail>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    if !valid_id(&input.request_id) {
        return Err(errors::invalid());
    }
    let valid = validate_training(
        &input.title,
        input.description.as_deref(),
        input.material_kind,
        input.material_url.as_deref(),
        input.material_file_id.as_deref(),
        input.due_days,
        input.renewal_months,
        &input.audience,
    )?;
    let questions = questions::validate(&input.questions)?;

    let earlier = sqlx::query_as::<_, (i64, String, Option<String>, Option<i64>, Option<String>)>(
        "SELECT id, title, material_url, material_file_id,
                CASE WHEN material_kind = 'text' THEN description END
         FROM trainings
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((id, title, url, file, lesson)) = earlier {
        let asked = questions::current(&mut tx, &member.workspace_id, id).await?;
        if asked.map(|(_, asked)| asked).unwrap_or_default() != questions
            || title != valid.title
            || url != valid.material_url
            || file != valid.material_file_id
            || (valid.material_kind == TrainingMaterialKind::Text && lesson != valid.description)
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let detail = read_detail(&mut tx, member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(detail)));
    }

    // One creator at a time per workspace, so the active count stays within the list's cap.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('trainings:' || $1, 0))")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let active = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM trainings WHERE workspace_id = $1 AND archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if active >= MAX_ACTIVE_TRAININGS {
        return Err(errors::conflict(ErrorCode::TrainingLimit));
    }
    check_targets(&mut tx, &member.workspace_id, &valid).await?;
    check_material_file(&mut tx, &member.workspace_id, valid.material_file_id).await?;
    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO trainings
             (workspace_id, request_id, created_by_member_id, title, description, material_kind,
              material_url, material_file_id, due_days, renewal_months, updated_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $3)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&input.request_id)
    .bind(&member.member_id)
    .bind(&valid.title)
    .bind(&valid.description)
    .bind(valid.material_kind)
    .bind(&valid.material_url)
    .bind(valid.material_file_id)
    .bind(valid.due_days)
    .bind(valid.renewal_months)
    .fetch_one(&mut *tx)
    .await
    .map_err(title_conflict)?;
    questions::replace(&mut tx, &member, id, questions).await?;
    replace_audience(&mut tx, &member, id, &valid).await?;
    tell_assigned(&mut tx, &member, AssignedIn::Training(id), &BTreeSet::new()).await?;
    record_event(&mut tx, &member, id, TrainingEventKind::Created, None, None).await?;
    let detail = read_detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(detail)))
}

/// The unique active title answers `training_title_taken`; anything else maps as usual.
fn title_conflict(error: sqlx::Error) -> AppError {
    let unique = error
        .as_database_error()
        .and_then(|database| database.constraint())
        .is_some_and(|constraint| constraint == "trainings_active_title");
    if unique {
        errors::conflict(ErrorCode::TrainingTitleTaken)
    } else {
        errors::database_input(error)
    }
}

#[utoipa::path(
    put,
    path = "/api/program/trainings/{id}",
    operation_id = "updateTraining",
    params(("id" = String, Path, description = "Training ID")),
    request_body = UpdateTraining,
    responses(
        (status = 200, description = "Training saved; its audience is now exactly the one sent, and targets kept keep their assignment dates", body = TrainingDetail),
        (status = 400, description = "Invalid training (see createTraining), or `expected_updated_at_required`", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Training unavailable in this scope", body = ApiError),
        (status = 409, description = "Another active training has this title, or `revision_changed`: the training changed since `expectedUpdatedAt`", body = ApiError),
        (status = 500, description = "Training could not be saved", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateTraining>, JsonRejection>,
) -> Result<Json<TrainingDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let valid = validate_training(
        &input.title,
        input.description.as_deref(),
        input.material_kind,
        input.material_url.as_deref(),
        input.material_file_id.as_deref(),
        input.due_days,
        input.renewal_months,
        &input.audience,
    )?;
    let questions = input
        .questions
        .as_deref()
        .map(questions::validate)
        .transpose()?;
    let expected_updated_at = input
        .expected_updated_at
        .ok_or_else(|| errors::invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    if lock_training(&mut tx, &member, id).await? != expected_updated_at {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    check_targets(&mut tx, &member.workspace_id, &valid).await?;
    check_material_file(&mut tx, &member.workspace_id, valid.material_file_id).await?;
    let read = read_training(&mut tx, &member, id).await?;
    sqlx::query(
        "UPDATE trainings
         SET title = $3, description = $4, material_kind = $5, material_url = $6,
             material_file_id = $7, due_days = $8, renewal_months = $9,
             updated_at = statement_timestamp(), updated_by_member_id = $10
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&valid.title)
    .bind(&valid.description)
    .bind(valid.material_kind)
    .bind(&valid.material_url)
    .bind(valid.material_file_id)
    .bind(valid.due_days)
    .bind(valid.renewal_months)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(title_conflict)?;
    if let Some(questions) = questions {
        questions::replace(&mut tx, &member, id, questions).await?;
    }
    let before = assigned(&mut tx, &member.workspace_id, AssignedIn::Training(id)).await?;
    replace_audience(&mut tx, &member, id, &valid).await?;
    tell_assigned(&mut tx, &member, AssignedIn::Training(id), &before).await?;
    let saved = read_training(&mut tx, &member, id).await?;
    let asks_others = saved.question_version != read.question_version;
    if asks_others {
        let kind = TrainingEventKind::QuestionsChanged;
        record_event(&mut tx, &member, id, kind, None, saved.question_version).await?;
    }
    if !asks_others || !saved.reads_like(&read) {
        record_event(&mut tx, &member, id, TrainingEventKind::Changed, None, None).await?;
    }
    let detail = read_detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post,
    path = "/api/program/trainings/{id}/archive",
    operation_id = "archiveTraining",
    params(("id" = String, Path, description = "Training ID")),
    request_body = TrainingActor,
    responses(
        (status = 204, description = "Training archived: nobody is asked to complete it any more; its completions are kept"),
        (status = 400, description = "Invalid training ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Training unavailable in this scope", body = ApiError),
        (status = 500, description = "Training could not be archived", body = ApiError)
    )
)]
pub async fn archive(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<TrainingActor>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    lock_training(&mut tx, &member, id).await?;
    sqlx::query(
        "UPDATE trainings
         SET archived_at = statement_timestamp(), archived_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    record_event(
        &mut tx,
        &member,
        id,
        TrainingEventKind::Archived,
        None,
        None,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/api/program/trainings/{id}/completions",
    operation_id = "recordTrainingCompletion",
    params(("id" = String, Path, description = "Training ID")),
    request_body = RecordTrainingCompletion,
    responses(
        (status = 201, description = "Completion recorded (a second record of the same day changes nothing, except that its proof is added to a completion that has none)", body = TrainingCompletionRecorded),
        (status = 400, description = "Invalid completion, or a date in the future or before 2000 (training_completion_date_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Training unavailable in this scope, or the person is not assigned to it", body = ApiError),
        (status = 409, description = "A completion of that day already stands with another proof document (training_completion_exists)", body = ApiError),
        (status = 500, description = "Completion could not be recorded", body = ApiError)
    )
)]
pub async fn record_completion(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordTrainingCompletion>, JsonRejection>,
) -> Result<(StatusCode, Json<TrainingCompletionRecorded>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let person = validation::positive_id(&input.person_id)?;
    let completed_on = not_after_today(input.completed_on)?;
    let reference = optional_text(input.reference.as_deref(), REFERENCE_MAX)?;
    lock_training(&mut tx, &member, id).await?;
    if read_person(&mut tx, &member, id, person).await?.is_none() {
        return Err(errors::not_found());
    }
    let document = match input.document_id {
        Some(document) => offboarding::proof_documents(&mut tx, &member, &[document])
            .await?
            .first()
            .copied(),
        None => None,
    };
    insert_completion(
        &mut tx,
        &member,
        id,
        person,
        NewCompletion {
            completed_on,
            reference: reference.as_deref(),
            document,
            self_attested: false,
            question_version: None,
        },
    )
    .await?;
    let person = read_person(&mut tx, &member, id, person)
        .await?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(TrainingCompletionRecorded {
            access: member,
            person,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/program/trainings/{id}/completions/{completion_id}/withdraw",
    operation_id = "withdrawTrainingCompletion",
    params(
        ("id" = String, Path, description = "Training ID"),
        ("completion_id" = String, Path, description = "Completion ID")
    ),
    request_body = TrainingActor,
    responses(
        (status = 204, description = "Completion withdrawn; it is kept with who withdrew it and when"),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Training or standing completion unavailable in this scope", body = ApiError),
        (status = 500, description = "Completion could not be withdrawn", body = ApiError)
    )
)]
pub async fn withdraw_completion(
    State(state): State<AppState>,
    Path((id, completion)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<TrainingActor>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let completion = validation::positive_id(&completion)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    lock_training(&mut tx, &member, id).await?;
    let person = sqlx::query_scalar::<_, i64>(
        "UPDATE training_completions
         SET withdrawn_at = statement_timestamp(), withdrawn_by_member_id = $4
         WHERE workspace_id = $1 AND training_id = $2 AND id = $3 AND withdrawn_at IS NULL
         RETURNING person_id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(completion)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    record_event(
        &mut tx,
        &member,
        id,
        TrainingEventKind::CompletionWithdrawn,
        Some(person),
        None,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

/// The directory person of the signed-in member, added first when the member has none yet.
async fn own_person(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<Option<i64>, AppError> {
    ensure_workspace_members_present_in_tx(&mut *connection, &member.workspace_id).await?;
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM policy_directory_people
         WHERE workspace_id = $1 AND member_id = $2 AND active",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[derive(FromRow)]
struct MyTrainingRow {
    id: i64,
    title: String,
    description: Option<String>,
    material_kind: TrainingMaterialKind,
    material_url: Option<String>,
    #[sqlx(json(nullable))]
    material_file: Option<TrainingMaterialFile>,
    renewal_months: Option<i32>,
    state: TrainingState,
    due_on: Option<NaiveDate>,
    completed_on: Option<NaiveDate>,
    question_version: Option<i32>,
    #[sqlx(json(nullable))]
    questions: Option<Vec<TrainingQuestion>>,
}

const MY_TRAINING_SELECT: &str = concat!(
    "SELECT training.id, training.title, training.description,
            training.material_kind, training.material_url, ",
    material_file_sql!(),
    " AS material_file, training.renewal_months,
            status.state, status.due_on, status.completed_on,
            training.question_version, asked.questions
     FROM training_person_status status
     JOIN trainings training
       ON (training.workspace_id, training.id) = (status.workspace_id, status.training_id)
     LEFT JOIN training_question_versions asked
       ON (asked.workspace_id, asked.training_id, asked.version)
          = (training.workspace_id, training.id, training.question_version)
     WHERE status.workspace_id = $1 AND status.person_id = $2"
);

impl From<MyTrainingRow> for MyTraining {
    fn from(row: MyTrainingRow) -> Self {
        Self {
            id: row.id.to_string(),
            title: row.title,
            description: row.description,
            material_kind: row.material_kind,
            material_url: row.material_url,
            material_file: row.material_file,
            renewal_months: row.renewal_months,
            state: row.state,
            due_on: row.due_on,
            completed_on: row.completed_on,
            question_version: row.question_version,
            questions: row
                .questions
                .unwrap_or_default()
                .into_iter()
                .map(MyTrainingQuestion::from)
                .collect(),
        }
    }
}

/// One training assigned to `person`, as they read it, or 404.
async fn read_mine(
    connection: &mut PgConnection,
    member: &Member,
    person: i64,
    training: i64,
) -> Result<MyTraining, AppError> {
    sqlx::query_as::<_, MyTrainingRow>(sqlx::AssertSqlSafe(format!(
        "{MY_TRAINING_SELECT} AND status.training_id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(person)
    .bind(training)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(MyTraining::from)
    .ok_or_else(errors::not_found)
}

#[utoipa::path(
    get,
    path = "/api/trainings/mine",
    operation_id = "listMyTrainings",
    responses(
        (status = 200, description = "Trainings assigned to the signed-in member: overdue, then due by date, then complete", body = MyTrainingList),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace member required", body = ApiError),
        (status = 500, description = "Trainings could not be read", body = ApiError)
    )
)]
pub async fn list_mine(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MyTrainingList>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let trainings = match own_person(&mut tx, &member).await? {
        None => Vec::new(),
        Some(person) => sqlx::query_as::<_, MyTrainingRow>(sqlx::AssertSqlSafe(format!(
            "{MY_TRAINING_SELECT}
             ORDER BY CASE status.state WHEN 'overdue' THEN 0 WHEN 'due' THEN 1
                                        WHEN 'excluded' THEN 3 ELSE 2 END,
                      status.due_on NULLS LAST, lower(training.title), training.id
             LIMIT $3"
        )))
        .bind(&member.workspace_id)
        .bind(person)
        .bind(MAX_ACTIVE_TRAININGS)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(MyTraining::from)
        .collect(),
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(MyTrainingList {
        access: member,
        trainings,
    }))
}

#[utoipa::path(
    post,
    path = "/api/trainings/{id}/complete",
    operation_id = "completeMyTraining",
    params(("id" = String, Path, description = "Training ID")),
    request_body = CompleteMyTraining,
    responses(
        (status = 200, description = "The signed-in member's completion is recorded (a second record of the same day changes nothing)", body = MyTraining),
        (status = 400, description = "Invalid request, or a date in the future or before 2000 (training_completion_date_invalid)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace member or matching session required", body = ApiError),
        (status = 404, description = "No such training is assigned to the signed-in member", body = ApiError),
        (status = 409, description = "The training ends with questions: complete it with `answerMyTraining` (training_questions_unanswered)", body = ApiError),
        (status = 500, description = "Completion could not be recorded", body = ApiError)
    )
)]
pub async fn complete_mine(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CompleteMyTraining>, JsonRejection>,
) -> Result<Json<MyTraining>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let completed_on = not_after_today(
        input
            .completed_on
            .unwrap_or_else(|| Utc::now().date_naive()),
    )?;
    let person = own_person(&mut tx, &member)
        .await?
        .ok_or_else(errors::not_found)?;
    lock_training(&mut tx, &member, id).await?;
    if read_mine(&mut tx, &member, person, id)
        .await?
        .question_version
        .is_some()
    {
        return Err(errors::conflict(ErrorCode::TrainingQuestionsUnanswered));
    }
    insert_completion(
        &mut tx,
        &member,
        id,
        person,
        NewCompletion {
            completed_on,
            reference: None,
            document: None,
            self_attested: true,
            question_version: None,
        },
    )
    .await?;
    let training = read_mine(&mut tx, &member, person, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(training))
}

const MATERIAL_FILE_FIELDS: &str = "material.id::text AS id, material.file_name,
    material.size_bytes, material.content_type, material.uploaded_at";

/// Where a material file upload goes, named in the query string.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewTrainingMaterial {
    workspace_id: String,
    member_id: String,
    request_id: String,
    file_name: String,
}

#[derive(FromRow)]
struct StoredMaterial {
    #[sqlx(flatten)]
    file: TrainingMaterialFile,
    content_digest: String,
}

impl StoredMaterial {
    fn matches(&self, received: &Received) -> bool {
        self.content_digest == received.digest
            && self.file.content_type == received.content_type
            && self.file.file_name == received.file_name
    }
}

/// The file an earlier upload with this request ID stored.
async fn material_by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<StoredMaterial>, AppError> {
    sqlx::query_as::<_, StoredMaterial>(sqlx::AssertSqlSafe(format!(
        "SELECT {MATERIAL_FILE_FIELDS}, material.content_digest
         FROM training_material_files material
         WHERE material.workspace_id = $1 AND material.uploaded_by_member_id = $2
           AND material.request_id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

fn replay_material(
    stored: StoredMaterial,
    received: &Received,
) -> Result<(StatusCode, Json<TrainingMaterialFile>), AppError> {
    if !stored.matches(received) {
        return Err(errors::conflict(ErrorCode::RequestIdReused));
    }
    Ok((StatusCode::OK, Json(stored.file)))
}

#[utoipa::path(
    post, path = "/api/program/training-files", operation_id = "uploadTrainingMaterial",
    params(
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this upload"),
        ("fileName" = String, Query, description = "Original file name")
    ),
    request_body(content = Vec<u8>, description = "The material's bytes: a PDF, PowerPoint slides (.pptx), a Word document (.docx), an MP4 video, or a PNG or JPEG image, up to the document size limit. The file name extension and contents must match the Content-Type. The server computes the SHA-256.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original upload for the exact request", body = TrainingMaterialFile),
        (status = 201, description = "File stored; name it as materialFileId when creating or editing a training", body = TrainingMaterialFile),
        (status = 400, description = "Invalid metadata, a file name with control or bidirectional characters, or an empty file", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already belongs to a different upload", body = ApiError),
        (status = 413, description = "File exceeds the document size limit", body = ApiError),
        (status = 415, description = "File type is not one training material may be, or the file name or contents do not match it", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "File could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured, or the malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn upload_material(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    headers: HeaderMap,
    query: Result<Query<NewTrainingMaterial>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<TrainingMaterialFile>), AppError> {
    let input = query.ok().map(|Query(input)| input);
    // The body streams with no pooled connection held: access is checked before it is read and
    // again, in the transaction that stores it, after it arrived.
    let (tx, member) = material_upload_scope(&state, &headers, input.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let input = input.ok_or_else(errors::invalid)?;
    let store = evidence_documents::storage(&state)?;
    let limits = evidence_documents::configured(limits).for_training();
    let received = evidence_documents::receive(
        &state,
        &member,
        &limits,
        &headers,
        &input.file_name,
        None,
        body,
    )
    .await?;
    let (mut tx, member) = material_upload_scope(&state, &headers, Some(&input)).await?;
    if let Some(stored) = material_by_request(&mut tx, &member, &input.request_id).await? {
        return replay_material(stored, &received);
    }

    let digest = received.digest.clone();
    if let Err(failure) =
        evidence_documents::lock_evidence_object_shared(&mut tx, &received.digest).await
    {
        let _ = tx.rollback().await;
        return Err(failure);
    }
    if let Err(failure) = received.write(store).await {
        let _ = tx.rollback().await;
        return Err(failure);
    }
    let outcome = async {
        let size = received.size()?;
        let file = sqlx::query_as::<_, TrainingMaterialFile>(sqlx::AssertSqlSafe(format!(
            "WITH material AS (
                 INSERT INTO training_material_files
                     (workspace_id, content_digest, size_bytes, content_type, file_name,
                      uploaded_by_member_id, request_id)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (workspace_id, uploaded_by_member_id, request_id) DO NOTHING
                 RETURNING *
             )
             SELECT {MATERIAL_FILE_FIELDS} FROM material"
        )))
        .bind(&member.workspace_id)
        .bind(&received.digest)
        .bind(size)
        .bind(&received.content_type)
        .bind(&received.file_name)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let Some(file) = file else {
            let stored = material_by_request(&mut tx, &member, &input.request_id)
                .await?
                .ok_or_else(|| errors::conflict(ErrorCode::RequestIdReused))?;
            return replay_material(stored, &received);
        };
        tx.commit().await.map_err(errors::database_unavailable)?;
        Ok((StatusCode::CREATED, Json(file)))
    }
    .await;
    if outcome.is_err() {
        evidence_documents::discard_unreferenced(&state.pool, store, &digest).await;
    }
    outcome
}

/// The signed-in program manager, bound to this upload request.
async fn material_upload_scope(
    state: &AppState,
    headers: &HeaderMap,
    input: Option<&NewTrainingMaterial>,
) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, Member), AppError> {
    let (tx, member) = evidence_documents::documents_operator(state, headers, None).await?;
    let input = input.ok_or_else(errors::invalid)?;
    evidence_documents::bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    Ok((tx, member))
}

/// The stored material of an active training as a download. A training without a file, archived
/// or in another workspace reads like a missing one.
async fn material_download(
    state: &AppState,
    connection: &mut PgConnection,
    workspace_id: &str,
    training: i64,
) -> Result<Response, AppError> {
    let (digest, content_type, file_name) = sqlx::query_as::<_, (String, String, String)>(
        "SELECT material.content_digest, material.content_type, material.file_name
         FROM trainings training
         JOIN training_material_files material
           ON (material.workspace_id, material.id)
              = (training.workspace_id, training.material_file_id)
         WHERE training.workspace_id = $1 AND training.id = $2
           AND training.archived_at IS NULL",
    )
    .bind(workspace_id)
    .bind(training)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let store = evidence_documents::storage(state)?;
    let file = evidence_documents::stored_pieces(store, &digest).await?;
    Ok(evidence_documents::attachment(
        &content_type,
        &file_name,
        file,
    ))
}

#[utoipa::path(
    get, path = "/api/program/trainings/{id}/material", operation_id = "downloadTrainingMaterial",
    params(("id" = String, Path, description = "Training ID")),
    responses(
        (status = 200, description = "The uploaded material as an attachment, never rendered inline", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid training ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Training, or its material file, unavailable in this scope", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match their hash", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download_material(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let response = material_download(&state, &mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(response)
}

#[utoipa::path(
    get, path = "/api/trainings/{id}/material", operation_id = "downloadMyTrainingMaterial",
    params(("id" = String, Path, description = "Training ID")),
    responses(
        (status = 200, description = "The uploaded material of a training assigned to the signed-in member, as an attachment", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid training ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace member required", body = ApiError),
        (status = 404, description = "No such training with a material file is assigned to the signed-in member", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match their hash", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download_my_material(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let person = own_person(&mut tx, &member)
        .await?
        .ok_or_else(errors::not_found)?;
    let assigned = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM training_person_status
                        WHERE workspace_id = $1 AND training_id = $2 AND person_id = $3)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(person)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if !assigned {
        return Err(errors::not_found());
    }
    let response = material_download(&state, &mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn material_addresses_are_absolute_web_addresses_without_credentials() {
        assert!(material_url("https://example.com/training").is_ok());
        assert!(material_url(" http://intranet.example/videos/1 ").is_ok());
        for refused in [
            "",
            "example.com/training",
            "ftp://example.com/file",
            "javascript:alert(1)",
            "https://user:secret@example.com/",
            "https://exa mple.com/",
            "https:///path",
        ] {
            assert!(material_url(refused).is_err(), "{refused}");
        }
        assert!(material_url(&format!("https://example.com/{}", "a".repeat(URL_MAX))).is_err());
    }
}
