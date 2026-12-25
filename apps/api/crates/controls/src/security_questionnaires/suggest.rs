//! Suggested answers from reviewed records: the answer library first, because a person already
//! approved those answers for a questionnaire, then the in-force policies.
//!
//! A record matches when it asks or covers the same topics (`topics`), in any wording or language,
//! or, as before topics existed, when it holds the question's own words. Each suggestion keeps the
//! topics it matched on, so the reviewer sees why it was made. A record that is about the same
//! thing but does not tell what was asked (how often, how long, how many, who) is left out.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use sqlx::PgConnection;

use super::{
    AnswerSourceKind, SecurityQuestionnaireSuggestions, SuggestSecurityAnswers, bound_to_session,
    library::origin_sql,
    lock_open, read_detail,
    topics::{self, Topics},
};
use crate::{ApiError, AppError, AppState, access, errors, validation};

/// A text as matching reads it, worked out once however many texts it is compared with.
struct About {
    topics: Topics,
    words: HashSet<String>,
}

impl About {
    fn of(text: &str) -> Self {
        Self {
            topics: topics::of(text),
            words: topics::word_set(text),
        }
    }
}

struct Question {
    position: i32,
    text: String,
    about: About,
    /// What it wants to know about its topics.
    asked: Topics,
}

struct Entry {
    id: i64,
    /// Read with the answer, so that it is this answer's origin.
    origin: Option<serde_json::Value>,
    answer: String,
    about: About,
    /// Topics its question leaves out and its answer names.
    also: Topics,
    /// What the question and its answer tell.
    tells: Topics,
}

/// A paragraph of an in-force policy.
struct Passage {
    policy_id: i64,
    revision: i32,
    text: String,
    about: About,
    tells: Topics,
}

/// A record an answer can come from.
trait Source {
    fn about(&self) -> &About;

    /// The topics to compare with a question's.
    fn topics_for(&self, _question: &Topics) -> Topics {
        self.about().topics.clone()
    }

    fn tells(&self) -> &Topics;

    /// Whether it tells everything the question wants to know.
    fn answers(&self, question: &Question) -> bool {
        question.asked.is_subset(self.tells())
    }
}

impl Source for Entry {
    fn about(&self) -> &About {
        &self.about
    }

    /// An answer on one of the question's topics counts for the others it names, so "Do you keep
    /// logs?" answered with "for 12 months" also answers how long.
    fn topics_for(&self, question: &Topics) -> Topics {
        let mut topics = self.about.topics.clone();
        if !topics.is_disjoint(question) {
            topics.extend(self.also.intersection(question));
        }
        topics
    }

    fn tells(&self) -> &Topics {
        &self.tells
    }
}

impl Source for Passage {
    fn about(&self) -> &About {
        &self.about
    }

    fn tells(&self) -> &Topics {
        &self.tells
    }
}

/// The suggestions of one call, as the columns the update reads.
#[derive(Default)]
struct Suggestions {
    positions: Vec<i32>,
    answers: Vec<String>,
    sources: Vec<AnswerSourceKind>,
    answer_ids: Vec<Option<i64>>,
    origins: Vec<Option<serde_json::Value>>,
    policy_ids: Vec<Option<i64>>,
    policy_revisions: Vec<Option<i32>>,
    /// Topic IDs hold no comma; PostgreSQL has no arrays of arrays of different lengths.
    topics: Vec<String>,
}

impl Suggestions {
    fn shared(question: &Topics, record: &Topics) -> String {
        let shared: Vec<&str> = question.intersection(record).copied().collect();
        shared.join(",")
    }

    fn add_entry(&mut self, question: &Question, entry: &Entry) {
        self.positions.push(question.position);
        self.answers.push(entry.answer.clone());
        self.sources.push(AnswerSourceKind::Library);
        self.answer_ids.push(Some(entry.id));
        self.origins.push(entry.origin.clone());
        self.policy_ids.push(None);
        self.policy_revisions.push(None);
        self.topics.push(Self::shared(
            &question.about.topics,
            &entry.topics_for(&question.about.topics),
        ));
    }

    fn add_passage(&mut self, question: &Question, passage: &Passage) {
        self.positions.push(question.position);
        self.answers.push(passage.text.clone());
        self.sources.push(AnswerSourceKind::Policy);
        self.answer_ids.push(None);
        self.origins.push(None);
        self.policy_ids.push(Some(passage.policy_id));
        self.policy_revisions.push(Some(passage.revision));
        self.topics
            .push(Self::shared(&question.about.topics, &passage.about.topics));
    }
}

async fn open_questions(
    db: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<Vec<Question>, AppError> {
    let rows: Vec<(i32, String)> = sqlx::query_as(
        "SELECT position, question FROM security_questionnaire_questions
         WHERE workspace_id = $1 AND questionnaire_id = $2 AND state = 'open'",
    )
    .bind(workspace)
    .bind(id)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(position, text)| Question {
            position,
            about: About::of(&text),
            asked: topics::asked(&text),
            text,
        })
        .collect())
}

/// When a library entry was last known to be right: for one that was imported and not edited since,
/// the day it was given to a customer, so an old answer does not come before a newer one.
macro_rules! last_known_sql {
    () => {
        "(CASE WHEN questionnaire_answers.revision = questionnaire_answers.import_revision
               THEN (SELECT origin.answered_on::timestamptz
                     FROM questionnaire_answer_imports origin
                     WHERE origin.workspace_id = questionnaire_answers.workspace_id
                       AND origin.id = questionnaire_answers.import_id)
               ELSE questionnaire_answers.updated_at END)"
    };
}

/// Library entries, the latest known first.
async fn library(db: &mut PgConnection, workspace: &str) -> Result<Vec<Entry>, AppError> {
    let rows: Vec<(i64, String, String, Option<serde_json::Value>)> = sqlx::query_as(concat!(
        "SELECT id, question, answer, ",
        origin_sql!("questionnaire_answers"),
        " FROM questionnaire_answers
         WHERE workspace_id = $1 AND archived_at IS NULL
         ORDER BY ",
        last_known_sql!(),
        " DESC, id DESC",
    ))
    .bind(workspace)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(id, question, answer, origin)| Entry {
            id,
            origin,
            about: About::of(&question),
            also: topics::named_in_answer(&answer),
            tells: topics::told(&format!("{question}\n{answer}")),
            answer,
        })
        .collect())
}

/// A paragraph that says something: more than a heading, which is one line with no full stop.
fn says_something(text: &str) -> bool {
    text.contains('\n') || text.ends_with(['.', '!', '?', ':', ';', '。'])
}

async fn passages(db: &mut PgConnection, workspace: &str) -> Result<Vec<Passage>, AppError> {
    let rows: Vec<(i64, i32, String)> = sqlx::query_as(
        "SELECT revision.policy_id, revision.revision, btrim(part, E' \\n\\r\\t')
         FROM program_policy_revision_lifecycle lifecycle
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = (lifecycle.workspace_id, lifecycle.policy_id)
          AND policy.retired_at IS NULL
         JOIN program_policy_revisions revision
           ON (revision.workspace_id, revision.policy_id, revision.revision)
              = (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
         CROSS JOIN LATERAL regexp_split_to_table(revision.content, '\\n[[:space:]]*\\n')
                            WITH ORDINALITY AS paragraph(part, place)
         WHERE lifecycle.workspace_id = $1 AND lifecycle.state = 'in_force'
         ORDER BY revision.policy_id, revision.revision DESC, place",
    )
    .bind(workspace)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .filter(|(_, _, text)| says_something(text))
        .map(|(policy_id, revision, text)| Passage {
            policy_id,
            revision,
            about: About::of(&text),
            tells: topics::told(&text),
            text,
        })
        .collect())
}

/// The library entries that share the question's own words, for the questions topics did not match:
/// every term of one question is in the other, so a short library question matches a longer
/// wording of it and the other way round. Best first for each question.
async fn library_by_words(
    db: &mut PgConnection,
    workspace: &str,
    questions: &[&Question],
) -> Result<Vec<(i32, i64)>, AppError> {
    let (positions, texts) = columns(questions);
    // Materialized, so each text is read once rather than once for every pair.
    sqlx::query_as(concat!(
        "WITH asked AS MATERIALIZED (
             SELECT position, plainto_tsquery('english', text) AS terms,
                    to_tsvector('english', text) AS words
             FROM unnest($2::integer[], $3::text[]) AS open(position, text)
         ), entry AS MATERIALIZED (
             SELECT id, search, ",
        last_known_sql!(),
        " AS last_known, plainto_tsquery('english', question) AS terms,
                    to_tsvector('english', question) AS words
             FROM questionnaire_answers
             WHERE workspace_id = $1 AND archived_at IS NULL
         )
         SELECT asked.position, entry.id
         FROM asked
         JOIN entry ON entry.words @@ asked.terms OR asked.words @@ entry.terms
         ORDER BY asked.position, ts_rank_cd(entry.search, asked.terms) DESC,
                  entry.last_known DESC, entry.id DESC",
    ))
    .bind(workspace)
    .bind(positions)
    .bind(texts)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)
}

/// The passages that hold every term of a question, as their place in `passages`, best first.
async fn passage_by_words(
    db: &mut PgConnection,
    passages: &[Passage],
    questions: &[&Question],
) -> Result<Vec<(i32, i64)>, AppError> {
    let (positions, texts) = columns(questions);
    let passages: Vec<&str> = passages
        .iter()
        .map(|passage| passage.text.as_str())
        .collect();
    sqlx::query_as(
        "WITH asked AS MATERIALIZED (
             SELECT position, plainto_tsquery('english', text) AS terms
             FROM unnest($1::integer[], $2::text[]) AS open(position, text)
         ), passage AS MATERIALIZED (
             SELECT place, to_tsvector('english', text) AS words
             FROM unnest($3::text[]) WITH ORDINALITY AS held(text, place)
         )
         SELECT asked.position, passage.place
         FROM asked
         JOIN passage ON passage.words @@ asked.terms
         ORDER BY asked.position, ts_rank_cd(passage.words, asked.terms) DESC, passage.place",
    )
    .bind(positions)
    .bind(texts)
    .bind(passages)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)
}

fn columns<'a>(questions: &[&'a Question]) -> (Vec<i32>, Vec<&'a str>) {
    questions
        .iter()
        .map(|question| (question.position, question.text.as_str()))
        .unzip()
}

/// The record most like the question; the first of equals.
fn best<'a, T: Source>(
    question: &Question,
    records: &'a [T],
    matches: impl Fn(&Topics, &Topics) -> bool,
) -> Option<&'a T> {
    let asked = &question.about;
    let mut best: Option<((f64, f64, usize), &T)> = None;
    for record in records {
        let about = record.about();
        let topics = record.topics_for(&asked.topics);
        if !matches(&asked.topics, &topics) || !record.answers(question) {
            continue;
        }
        let rank = (
            topics::likeness(&asked.topics, &topics),
            // Between equals, the one whose own question is closer.
            topics::likeness(&asked.topics, &about.topics),
            asked.words.intersection(&about.words).count(),
        );
        if best.is_none_or(|(most, _)| rank > most) {
            best = Some((rank, record));
        }
    }
    best.map(|(_, record)| record)
}

async fn suggestions(
    db: &mut PgConnection,
    workspace: &str,
    questions: &[Question],
) -> Result<Suggestions, AppError> {
    let mut found = Suggestions::default();
    let library = library(db, workspace).await?;
    let mut left = Vec::new();
    for question in questions {
        match best(question, &library, topics::same_question) {
            Some(entry) => found.add_entry(question, entry),
            None => left.push(question),
        }
    }
    let by_words = library_by_words(db, workspace, &left).await?;
    left.retain(|question| {
        let entry = by_words
            .iter()
            .filter(|(position, _)| *position == question.position)
            .filter_map(|(_, id)| library.iter().find(|entry| entry.id == *id))
            .find(|entry| entry.answers(question));
        if let Some(entry) = entry {
            found.add_entry(question, entry);
        }
        entry.is_none()
    });
    if left.is_empty() {
        return Ok(found);
    }
    let passages = passages(db, workspace).await?;
    left.retain(|question| {
        let passage = best(question, &passages, topics::answers);
        if let Some(passage) = passage {
            found.add_passage(question, passage);
        }
        passage.is_none()
    });
    let by_words = passage_by_words(db, &passages, &left).await?;
    for question in left {
        let passage = by_words
            .iter()
            .filter(|(position, _)| *position == question.position)
            .filter_map(|(_, place)| passages.get(usize::try_from(place - 1).ok()?))
            .find(|passage| passage.answers(question));
        if let Some(passage) = passage {
            found.add_passage(question, passage);
        }
    }
    Ok(found)
}

#[utoipa::path(
    post,
    path = "/api/security-questionnaires/{id}/suggestions",
    operation_id = "suggestSecurityAnswers",
    params(("id" = String, Path, description = "Security questionnaire ID")),
    request_body = SuggestSecurityAnswers,
    responses(
        (status = 200, description = "Every question with no answer that the answer library or an in-force policy matches now holds a suggestion; the questionnaire as it stands now", body = SecurityQuestionnaireSuggestions),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Security questionnaire unavailable in this scope", body = ApiError),
        (status = 409, description = "The questionnaire is completed (questionnaire_completed)", body = ApiError),
        (status = 500, description = "Suggestions could not be stored", body = ApiError)
    )
)]
pub async fn suggest(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SuggestSecurityAnswers>, JsonRejection>,
) -> Result<Json<SecurityQuestionnaireSuggestions>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    lock_open(&mut tx, &member, id).await?;

    let questions = open_questions(&mut tx, &member.workspace_id, id).await?;
    let found = suggestions(&mut tx, &member.workspace_id, &questions).await?;
    let filled = sqlx::query(
        "UPDATE security_questionnaire_questions question
         SET answer = suggestion.answer,
             state = 'suggested',
             source = suggestion.source,
             source_answer_id = suggestion.answer_id,
             source_origin = suggestion.origin,
             source_policy_id = suggestion.policy_id,
             source_policy_revision = suggestion.policy_revision,
             matched_topics = string_to_array(suggestion.topics, ','),
             revision = question.revision + 1
         FROM unnest($3::integer[], $4::text[], $5::text[], $6::bigint[], $7::bigint[],
                     $8::integer[], $9::text[], $10::jsonb[])
              AS suggestion(position, answer, source, answer_id, policy_id, policy_revision, topics,
                            origin)
         WHERE question.workspace_id = $1 AND question.questionnaire_id = $2
           AND question.position = suggestion.position
           AND question.state = 'open'",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(found.positions)
    .bind(found.answers)
    .bind(found.sources)
    .bind(found.answer_ids)
    .bind(found.policy_ids)
    .bind(found.policy_revisions)
    .bind(found.topics)
    .bind(found.origins)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected();

    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SecurityQuestionnaireSuggestions {
        access: detail.access,
        questionnaire: detail.questionnaire,
        questions: detail.questions,
        filled: i64::try_from(filled).unwrap_or(i64::MAX),
    }))
}
