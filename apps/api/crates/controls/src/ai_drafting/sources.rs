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
    let name = member
        .workspace_name
        .clone()
        .unwrap_or_else(|| "Unnamed workspace".into());
    let mut records = vec![
        Record::new(
            "template",
            template.id.clone(),
            template.title.clone(),
            Some(template.version.into()),
            template.content.clone(),
        ),
        Record::new(
            "workspace",
            member.workspace_id.clone(),
            "Workspace profile".into(),
            None,
            name,
        ),
    ];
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
    // search drafts, retired policies, future publications or unapproved answers.
    type Candidate = (bool, String, String, Option<i64>, String);
    let rows = sqlx::query_as::<_, Candidate>(
        "WITH candidates AS (
            SELECT true AS policy, r.policy_id::text AS id, r.title, r.revision::bigint AS revision,r.content
            FROM program_policy_revisions r
            JOIN program_policy_revision_lifecycle l USING(workspace_id,policy_id,revision)
            JOIN program_policies p ON p.workspace_id=r.workspace_id AND p.id=r.policy_id
            WHERE r.workspace_id=$1 AND l.state='in_force' AND p.retired_at IS NULL
            UNION ALL
            SELECT false,id,title,NULL,answer FROM ai_drafting_library_answers
            WHERE workspace_id=$1 AND approved
        ), ranked AS (
            SELECT *,row_number() OVER (PARTITION BY policy ORDER BY
              ts_rank(to_tsvector('english',title || ' ' || content),
                      plainto_tsquery('english',$2)) DESC,CASE WHEN policy THEN id::bigint END,id) AS position
            FROM candidates WHERE to_tsvector('english',title || ' ' || content) @@ plainto_tsquery('english',$2)
        )
        SELECT policy,id,title,revision,content FROM ranked WHERE position <= $3 ORDER BY position,policy")
        .bind(workspace).bind(question).bind(limits::DRAFT_MATCHES_PER_COLLECTION).fetch_all(db).await.map_err(database_unavailable)?;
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
                revision,
                content,
            )
        })
        .collect())
}
