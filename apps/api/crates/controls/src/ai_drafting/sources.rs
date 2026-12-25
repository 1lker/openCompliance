use chrono::NaiveDate;
use open_compliance_core::{
    AppError,
    access::Member,
    errors::{database_unavailable, not_found},
    limits,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    control_register::{policies::pictures::described, policy_templates},
    security_questionnaires::{
        library::{AnswerOrigin, origin_sql},
        topics,
    },
};

/// A record a draft was written from.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct DraftingSource {
    kind: String,
    id: String,
    title: String,
    revision: Option<i64>,
    /// The earlier questionnaire a library answer was imported from.
    #[serde(default)]
    origin: Option<AnswerOrigin>,
}

pub(super) struct Record {
    pub source: DraftingSource,
    content: String,
    /// The day a library answer was given or last edited.
    as_of: Option<NaiveDate>,
}

impl Record {
    fn new(
        kind: &'static str,
        id: String,
        title: String,
        revision: Option<i64>,
        content: String,
    ) -> Self {
        Self {
            source: DraftingSource {
                kind: kind.to_owned(),
                id,
                title,
                revision,
                origin: None,
            },
            content,
            as_of: None,
        }
    }

    /// What the provider receives: how old a library answer is, but never whom it was given to.
    pub(super) fn sent(&self) -> Value {
        let DraftingSource {
            kind,
            id,
            title,
            revision,
            origin: _,
        } = &self.source;
        let mut sent = json!({
            "source": {"kind": kind, "id": id, "title": title, "revision": revision},
            "content": self.content,
        });
        if let Some(day) = self.as_of {
            sent["asOf"] = json!(day);
        }
        sent
    }
}

pub(super) async fn policy(
    db: &mut PgConnection,
    member: &Member,
    id: &str,
    language: Option<&str>,
) -> Result<Vec<Record>, AppError> {
    let template = policy_templates::find(id)?.ok_or_else(not_found)?;
    let text = template
        .text(language.unwrap_or(policy_templates::BASE_LANGUAGE))
        .ok_or_else(not_found)?;
    // The workspace name stays here: the editor fills [Organization Name] itself, and a provider
    // that knows the name writes it over the placeholder, which the editor can then no longer fill.
    let mut records = vec![Record::new(
        "template",
        template.id.clone(),
        text.title.to_owned(),
        Some(template.version.into()),
        text.content.to_owned(),
    )];
    let scope = sqlx::query_as::<_, (String, String, i64, String)>(
        "SELECT id::text,name,revision::bigint,kind::text || ': ' || description
         FROM program_scope_current_entries
         WHERE workspace_id=$1 AND program_scope_entry_in_scope(workspace_id,id,
           (now() AT TIME ZONE 'UTC')::date,(now() AT TIME ZONE 'UTC')::date)
         ORDER BY kind='entity' DESC,id LIMIT $2",
    )
    .bind(&member.workspace_id)
    .bind(limits::DRAFT_SCOPE_ENTRIES)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)?;
    records.extend(scope.into_iter().map(|(id, title, revision, content)| {
        Record::new("scope", id, title, Some(revision), content)
    }));
    Ok(records)
}

/// A policy or library entry that may answer a question.
#[derive(sqlx::FromRow)]
struct Candidate {
    policy: bool,
    id: String,
    title: String,
    revision: i64,
    content: String,
    /// The day a library entry was given or last edited.
    as_of: Option<NaiveDate>,
    #[sqlx(json(nullable))]
    origin: Option<AnswerOrigin>,
    /// Its rank by words (0: none shared).
    rank: f32,
}

/// How much of a policy or entry is about the question, going by the part most like it.
fn likeness(question: &topics::Topics, title: &str, content: &str) -> f64 {
    let title = topics::of(title);
    content
        .split("\n\n")
        .map(|part| {
            let about = topics::of(part).union(&title).copied().collect();
            topics::likeness(question, &about)
        })
        .fold(0.0, f64::max)
}

/// The records a question is answered from, in any language; none when nothing matches.
pub(super) async fn answers(
    db: &mut PgConnection,
    workspace: &str,
    question: &str,
) -> Result<Vec<Record>, AppError> {
    // Never read drafts, retired policies, future publications or archived library entries.
    // The words rank records that are equally close, and find them for a question whose topics are
    // not known: any meaningful word, because a questionnaire question is a full sentence and no
    // single record repeats every word of it.
    let rows: Vec<Candidate> = sqlx::query_as(concat!(
        "WITH terms AS (
            -- Cast, not to_tsquery: the words are already stemmed, and stemming twice loses some.
            SELECT replace(plainto_tsquery('english',$2)::text,'&','|')::tsquery AS query
        ), candidates AS (
            SELECT true AS policy, r.policy_id AS id, r.title, r.revision::bigint AS revision,
                   r.content, to_tsvector('english',r.title || ' ' || r.content) AS search,
                   NULL::jsonb AS origin, NULL::date AS edited_on
            FROM program_policy_revisions r
            JOIN program_policy_revision_lifecycle l USING(workspace_id,policy_id,revision)
            JOIN program_policies p ON p.workspace_id=r.workspace_id AND p.id=r.policy_id
            WHERE r.workspace_id=$1 AND l.state='in_force' AND p.retired_at IS NULL
            UNION ALL
            SELECT false, entry.id, question, revision::bigint, answer, search, ",
        origin_sql!("entry"),
        ", (updated_at AT TIME ZONE 'UTC')::date
            FROM questionnaire_answers entry
            WHERE workspace_id=$1 AND archived_at IS NULL
        )
        SELECT policy, id::text, title, revision, content, origin,
               CASE WHEN (origin->>'isEdited')::boolean IS FALSE
                    THEN (origin->>'answeredOn')::date ELSE edited_on END AS as_of,
               CASE WHEN search @@ terms.query THEN ts_rank(search, terms.query) ELSE 0 END AS rank
        FROM candidates, terms ORDER BY id"
    ))
    .bind(workspace)
    .bind(question)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)?;
    let asked = topics::of(question);
    let mut ranked: Vec<(f64, Candidate)> = rows
        .into_iter()
        .map(|row| (likeness(&asked, &row.title, &row.content), row))
        // A shared word alone says little, so it counts only for a question whose topics are not
        // known. Otherwise a record that covers none of them stays here and is not sent to the
        // provider.
        .filter(|(like, row)| *like > 0.0 || (asked.is_empty() && row.rank > 0.0))
        .collect();
    ranked.sort_by(|one, other| {
        (other.0.total_cmp(&one.0))
            .then_with(|| other.1.rank.total_cmp(&one.1.rank))
            .then_with(|| other.1.as_of.cmp(&one.1.as_of))
    });
    // The best of each collection, so one cannot crowd the other out.
    let mut records = Vec::new();
    for wanted in [false, true] {
        records.extend(
            ranked
                .iter()
                .filter(|(_, row)| row.policy == wanted)
                .take(limits::DRAFT_MATCHES_PER_COLLECTION)
                .map(|(_, row)| {
                    let mut record = Record::new(
                        if row.policy { "policy" } else { "answer" },
                        row.id.clone(),
                        row.title.clone(),
                        Some(row.revision),
                        described(&row.content),
                    );
                    record.source.origin.clone_from(&row.origin);
                    record.as_of = row.as_of;
                    record
                }),
        );
    }
    Ok(records)
}
