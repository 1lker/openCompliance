use super::*;
use crate::{control_register::policies::acknowledgements as policy, remediation_tasks::ad_hoc};
use axum::Json;
use serde_json::json;
use sqlx::Acquire;

fn reply(text: &str) -> Response {
    Json(json!({"response_type":"ephemeral","blocks":[{"type":"section","text":{"type":"plain_text","text":text}}]})).into_response()
}

async fn due(tx: &mut Tx<'_>, m: &Member, origin: &str) -> Result<String> {
    let mut lines = Vec::new();
    if route_guard::ASSIGNED_WORK.admits(m) {
        let rows=sqlx::query_as::<_,(String,i64,String,String)>(
            "SELECT 'task',id,title,due_on::text FROM ad_hoc_tasks WHERE workspace_id=$1 AND owner_member_id=$2 AND outcome IS NULL
             UNION ALL SELECT 'action',nonconformity_id,title,due_on::text FROM
             (SELECT DISTINCT ON(nonconformity_id) * FROM nonconformity_revisions WHERE workspace_id=$1 ORDER BY nonconformity_id,revision DESC) latest
             WHERE owner_member_id=$2 AND status='open' ORDER BY 4,2 LIMIT 6")
        .bind(&m.workspace_id).bind(&m.member_id).fetch_all(&mut **tx).await?;
        for (kind, id, title, date) in rows {
            let command = if kind == "task" {
                format!(" · /compliance complete {id}")
            } else {
                String::new()
            };
            lines.push(format!("{date} · {kind} · {}{command}", short(&title)));
        }
    }
    let assignments=sqlx::query_as::<_,(String,String,i32,String,String,Option<chrono::NaiveDate>,bool)>(sqlx::AssertSqlSafe(format!(
        "SELECT id,policy_id,revision,title,effective_content,due_on,second_text IS NOT NULL FROM ({} AND grant_row.recipient_member_id=$2
        AND ack.acknowledged_at IS NULL AND (round.id IS NULL OR round.closed_at IS NULL)
        AND NOT EXISTS (SELECT 1 FROM policy_distribution_recipients rec WHERE (rec.workspace_id,rec.assignment_id)=(assignment.workspace_id,assignment.id) AND rec.closed_state IS NOT NULL)
        AND {}) pending ORDER BY due_on,id LIMIT 6",policy::ASSIGNMENT_SELECT,policy::IN_FORCE)))
        .bind(&m.workspace_id).bind(&m.member_id).fetch_all(&mut **tx).await?;
    if !assignments.is_empty() {
        lines.push(format!(
            "Read your policies at {origin}/assigned-policies. By using ack you confirm “{}”",
            policy::AGREEMENT_STATEMENT
        ));
    }
    for (id, pid, revision, title, content, date, two_texts) in assignments {
        let due = date
            .map(|v| v.to_string())
            .unwrap_or_else(|| "No deadline".into());
        // Slack cannot tell which of a policy's two texts was read, and the record has to say it.
        if two_texts {
            lines.push(format!(
                "{due} · {} (v{revision}) · read and accept it at {origin}/assigned-policies?assignment={id}",
                short(&title)
            ));
            continue;
        }
        let digest = policy::revision_digest(
            &m.workspace_id,
            pid.parse()?,
            revision,
            &title,
            &content,
            None,
        )
        .map_err(|_| "invalid policy")?;
        lines.push(format!(
            "{due} · {} (v{revision}) · /compliance ack {id} {digest}",
            short(&title)
        ));
    }
    if lines.is_empty() {
        return Ok("No outstanding tasks, corrective actions or policies.".into());
    }
    Ok(format!(
        "Upcoming and overdue · {origin}/my-work\n{}",
        lines.join("\n")
    ))
}
fn short(title: &str) -> String {
    title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(72)
        .collect()
}

pub(super) async fn command(
    state: &AppState,
    w: &str,
    s: &Slack,
    body: &[u8],
    sig: &str,
) -> Result<Response> {
    let form = url::form_urlencoded::parse(body)
        .into_owned()
        .collect::<HashMap<_, _>>();
    let field = |key: &str| form.get(key).map(String::as_str).unwrap_or_default();
    if field("team_id") != s.team || field("command") != "/compliance" {
        return Ok(StatusCode::UNAUTHORIZED.into_response());
    }
    let mut tx = begin(state, w).await?;
    if !claim(&mut tx, w, sig).await? {
        return Ok(reply("This command was already received."));
    }
    let mapped = match s.users.get(field("user_id")) {
        Some(id) => mapped_member(&mut tx, w, id, s.saved_by.as_deref())
            .await
            .ok(),
        None => None,
    };
    let Some(m) = mapped else {
        activity(&mut tx, w, "system", "slack_conflict", "identity").await?;
        tx.commit().await?;
        return Ok(reply(
            "Sync conflict. Ask an administrator to check your account mapping.",
        ));
    };
    let id = m.member_id.as_str();
    let text = field("text").to_ascii_lowercase();
    let words = text
        .trim_end_matches('?')
        .split_whitespace()
        .collect::<Vec<_>>();
    let mut write = tx.begin().await?;
    let result = match words.as_slice() {
        [] | ["due"] | ["what", "is", "due", "for", "me"] => {
            let text = due(&mut write, &m, state.access.origin()).await?;
            write.commit().await?;
            tx.commit().await?;
            return Ok(reply(&text));
        }
        ["complete", n] if n.parse::<i64>().is_ok_and(|v| v > 0) => {
            let task = n.parse::<i64>()?;
            let owned = sqlx::query_scalar::<_, bool>(
                "SELECT true FROM ad_hoc_tasks
                 WHERE workspace_id=$1 AND id=$2 AND owner_member_id=$3 AND outcome IS NULL FOR UPDATE",
            )
            .bind(w)
            .bind(task)
            .bind(id)
            .fetch_optional(&mut *write)
            .await?;
            (
                route_guard::ASSIGNED_WORK.admits(&m)
                    && owned == Some(true)
                    && ad_hoc::complete_owned(&mut write, &m, task, None)
                        .await
                        .is_ok(),
                "slack_completed",
                format!("task {task}"),
                "Task completed.",
            )
        }
        ["ack", n, digest] if n.parse::<i64>().is_ok_and(|v| v > 0) => {
            let assignment = n.parse::<i64>()?;
            (
                route_guard::ANY_MEMBER.admits(&m)
                    && policy::acknowledge_assignment(
                        &mut write,
                        &m,
                        assignment,
                        &open_compliance_core::canonical_json::hex_lower(Sha256::digest(sig)),
                        digest,
                        None,
                    )
                    .await
                    .is_ok(),
                "slack_acknowledged",
                format!("policy {assignment}"),
                "Policy acknowledged.",
            )
        }
        _ => {
            return Ok(reply(
                "Use /compliance due to see your work and available commands.",
            ));
        }
    };
    let (ok, kind, record, message) = result;
    if ok {
        write.commit().await?;
    } else {
        write.rollback().await?;
    }
    activity(
        &mut tx,
        w,
        id,
        if ok { kind } else { "slack_conflict" },
        &record,
    )
    .await?;
    tx.commit().await?;
    Ok(reply(if ok {
        message
    } else {
        "Sync conflict. Check /compliance due for your current assignments."
    }))
}
