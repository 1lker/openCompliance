use open_compliance_core::{
    AppError,
    access::Member,
    errors::{database_unavailable, not_found},
    limits,
};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

#[derive(Serialize, ToSchema)]
pub struct DraftingSource {
    kind: &'static str,
    id: String,
    title: String,
    revision: Option<i64>,
}

#[derive(Serialize)]
pub(super) struct Record {
    pub source: DraftingSource,
    content: String,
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
                kind,
                id,
                title,
                revision,
            },
            content,
        }
    }
}

pub(super) async fn policy(
    db: &mut PgConnection,
    member: &Member,
    id: &str,
) -> Result<Vec<Record>, AppError> {
    let template = crate::control_register::policy_templates::find(id)?.ok_or_else(not_found)?;
    // The workspace name stays here: the editor fills [Organization Name] itself, and a provider
    // that knows the name writes it over the placeholder, which the editor can then no longer fill.
    let mut records = vec![Record::new(
        "template",
        template.id.clone(),
        template.title.clone(),
        Some(template.version.into()),
        template.content.clone(),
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

pub(super) async fn answers(
    db: &mut PgConnection,
    workspace: &str,
    question: &str,
) -> Result<Vec<Record>, AppError> {
    // Rank within each collection, so one cannot crowd the other out. Never
    // search drafts, retired policies, future publications or archived library entries.
    // A record matches when it shares any meaningful word with the question: a questionnaire
    // question is a full sentence, and no single record repeats every word of it.
    type Candidate = (bool, String, String, i64, String);
    let rows = sqlx::query_as::<_, Candidate>(
        "WITH terms AS (
            -- Cast, not to_tsquery: the words are already stemmed, and stemming twice loses some.
            SELECT replace(plainto_tsquery('english',$2)::text,'&','|')::tsquery AS query
        ), candidates AS (
            SELECT true AS policy, r.policy_id AS id, r.title, r.revision::bigint AS revision,
                   r.content, to_tsvector('english',r.title || ' ' || r.content) AS search
            FROM program_policy_revisions r
            JOIN program_policy_revision_lifecycle l USING(workspace_id,policy_id,revision)
            JOIN program_policies p ON p.workspace_id=r.workspace_id AND p.id=r.policy_id
            WHERE r.workspace_id=$1 AND l.state='in_force' AND p.retired_at IS NULL
            UNION ALL
            SELECT false, id, question, revision::bigint, answer, search
            FROM questionnaire_answers
            WHERE workspace_id=$1 AND archived_at IS NULL
        ), ranked AS (
            SELECT *, row_number() OVER (PARTITION BY policy ORDER BY
              ts_rank(search, terms.query) DESC, id) AS position
            FROM candidates, terms WHERE search @@ terms.query
        )
        SELECT policy,id::text,title,revision,content FROM ranked
        WHERE position <= $3 ORDER BY position,policy",
    )
    .bind(workspace)
    .bind(question)
    .bind(limits::DRAFT_MATCHES_PER_COLLECTION)
    .fetch_all(db)
    .await
    .map_err(database_unavailable)?;
    if rows.is_empty() {
        return Err(not_found());
    }
    Ok(rows
        .into_iter()
        .map(|(policy, id, title, revision, content)| {
            Record::new(
                if policy { "policy" } else { "answer" },
                id,
                title,
                Some(revision),
                content,
            )
        })
        .collect())
}
