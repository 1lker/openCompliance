use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
    response::Response,
};
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use utoipa::{IntoParams, ToSchema};

use super::{
    PolicyLifecycleState, PolicyReviewDecision, PolicyRevision, PolicyTemplateOrigin,
    pdf::{
        date,
        markdown::{Block, blocks, with_numbered_titles},
        revision_pictures, timestamp,
    },
    require_policy, revision, revision_number,
    second_text::whole,
    summary,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{invalid, not_found, policy_templates, positive_id},
    errors,
};

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
pub struct ComparisonQuery {
    /// Earlier revision number.
    from: String,
    /// Later revision number.
    to: String,
}

#[derive(Clone, Copy, Serialize, ToSchema, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum PolicyTextChangeKind {
    Unchanged,
    Added,
    Removed,
}

#[derive(Serialize, ToSchema, Debug)]
struct PolicyTextChange {
    kind: PolicyTextChangeKind,
    /// Consecutive lines with the same kind, joined with line breaks.
    text: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyComparison {
    access: Member,
    from: PolicyRevision,
    to: PolicyRevision,
    changes: Vec<PolicyTextChange>,
    /// Line changes of the text in the second language; absent when neither revision has one. When both revisions have
    /// two texts, each text of the later one is compared with the text in the same language.
    #[serde(skip_serializing_if = "Option::is_none")]
    second_text_changes: Option<Vec<PolicyTextChange>>,
}

#[utoipa::path(
    get, path="/api/program/policies/{id}/comparison", operation_id="compareProgramPolicyRevisions",
    params(("id"=String,Path,description="Policy ID"),ComparisonQuery),
    responses(
        (status=200,description="Line changes between two revisions of one policy",body=PolicyComparison),
        (status=400,description="Invalid policy ID or revision numbers",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy or revision unavailable in this scope",body=ApiError),
        (status=500,description="Revisions could not be read",body=ApiError)
    )
)]
pub async fn compare(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ComparisonQuery>, QueryRejection>,
) -> Result<Json<PolicyComparison>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (from, to) = (revision_number(&query.from)?, revision_number(&query.to)?);
    if from == to {
        return Err(invalid());
    }
    require_policy(&mut tx, &member, id, false).await?;
    let from = revision(&mut tx, &member, id, from).await?;
    let to = revision(&mut tx, &member, id, to).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let (changes, second_text_changes) = text_changes(&from, &to);
    Ok(Json(PolicyComparison {
        access: member,
        from,
        to,
        changes,
        second_text_changes,
    }))
}

/// The policy's current text beside the text of the starter template it was started from, as this
/// release ships it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTemplateComparison {
    access: Member,
    /// The policy's current revision.
    revision: PolicyRevision,
    template: PolicyTemplateOrigin,
    /// Line changes from the current revision's text to the template text this release ships. Nothing
    /// is applied to the policy.
    changes: Vec<PolicyTextChange>,
}

#[utoipa::path(
    get, path="/api/program/policies/{id}/template-comparison", operation_id="compareProgramPolicyWithTemplate",
    params(("id"=String,Path,description="Policy ID")),
    responses(
        (status=200,description="Line changes from the policy's current text to the starter template text this release ships",body=PolicyTemplateComparison),
        (status=400,description="Invalid policy ID",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy unavailable in this scope, not started from a template, or its template is no longer shipped",body=ApiError),
        (status=500,description="Policy could not be read",body=ApiError)
    )
)]
pub async fn compare_with_template(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PolicyTemplateComparison>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    require_policy(&mut tx, &member, id, false).await?;
    let policy = summary(&mut tx, &member, id).await?;
    let template = policy.template.ok_or_else(not_found)?;
    let shipped = policy_templates::find(&template.id)?
        .and_then(|shipped| shipped.text(&template.language))
        .ok_or_else(not_found)?;
    let current = revision(&mut tx, &member, id, policy.current_revision).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let changes = line_changes(&current.content, shipped.content);
    Ok(Json(PolicyTemplateComparison {
        access: member,
        revision: current,
        template,
        changes,
    }))
}

/// The changes of the first and the second text between two revisions.
fn text_changes(
    from: &PolicyRevision,
    to: &PolicyRevision,
) -> (Vec<PolicyTextChange>, Option<Vec<PolicyTextChange>>) {
    let second = |revision: &PolicyRevision| {
        revision
            .second_text
            .as_ref()
            .map_or("", |text| text.content.as_str())
            .to_owned()
    };
    match (&from.second_text, &to.second_text) {
        (None, None) => (line_changes(&from.content, &to.content), None),
        (Some(before), Some(after)) => {
            let earlier = |language: &str| {
                if language == before.first_language {
                    from.content.as_str()
                } else if language == before.language {
                    before.content.as_str()
                } else {
                    ""
                }
            };
            (
                line_changes(earlier(&after.first_language), &to.content),
                Some(line_changes(earlier(&after.language), &after.content)),
            )
        }
        _ => (
            line_changes(&from.content, &to.content),
            Some(line_changes(&second(from), &second(to))),
        ),
    }
}

/// How many times a comparison may read a whole text to tell which blank lines matter. Past it, a blank line counts
/// as a change: too much is listed, never too little.
const MAX_READINGS: usize = 64;

/// The lines of `after` that were added to or removed from `before`, in order, as they were written.
///
/// The web editor writes a text it saves in its own way: two spaces before a line break, a mark before a numbered
/// section title, a blank line before a list. Those are no changes here. A blank line that changes how the text reads
/// (between a paragraph and `---`, inside a table) is one, listed with the lines around it.
fn line_changes(before: &str, after: &str) -> Vec<PolicyTextChange> {
    let before_lines: Vec<&str> = before.split('\n').collect();
    let after_lines: Vec<&str> = after.split('\n').collect();
    let (before_read, after_read) = (with_numbered_titles(before), with_numbered_titles(after));
    // Consecutive lines of the same kind.
    let mut runs: Vec<(ChangeTag, Vec<&str>)> = Vec::new();
    for change in TextDiff::from_slices(
        &before_read
            .split('\n')
            .map(str::trim_end)
            .collect::<Vec<_>>(),
        &after_read
            .split('\n')
            .map(str::trim_end)
            .collect::<Vec<_>>(),
    )
    .iter_all_changes()
    {
        let line = match (change.new_index(), change.old_index()) {
            (Some(index), _) => after_lines[index],
            (None, Some(index)) => before_lines[index],
            (None, None) => continue,
        };
        match runs.last_mut() {
            Some((kind, lines)) if *kind == change.tag() => lines.push(line),
            _ => runs.push((change.tag(), vec![line])),
        }
    }
    let blank: Vec<usize> = (0..runs.len())
        .filter(|&index| {
            let (kind, lines) = &runs[index];
            *kind != ChangeTag::Equal && lines.iter().all(|line| line.trim().is_empty())
        })
        .collect();
    let mut readings = MAX_READINGS;
    let unread = blank_lines_without_effect(&runs, &blank, &blocks(after), &mut readings);

    // Every line with whether the earlier and the later text show it as changed.
    let mut lines: Vec<(ChangeTag, &str, bool)> = Vec::new();
    let mut marks_next = false;
    for (index, (kind, run)) in runs.iter().enumerate() {
        if unread.binary_search(&index).is_ok() {
            continue;
        }
        let is_blank_change = blank.binary_search(&index).is_ok();
        if is_blank_change {
            // The line above it reads differently now, so it is part of the change.
            for (_, text, changed) in lines.iter_mut().rev() {
                *changed = true;
                if !text.trim().is_empty() {
                    break;
                }
            }
        }
        for line in run {
            let changed = *kind != ChangeTag::Equal || marks_next;
            lines.push((*kind, line, changed));
            if !line.trim().is_empty() {
                marks_next = false;
            }
        }
        marks_next = marks_next || is_blank_change;
    }

    let mut changes: Vec<PolicyTextChange> = Vec::new();
    for group in lines.chunk_by(|a, b| a.2 == b.2) {
        if !group[0].2 {
            for (_, line, _) in group {
                push_line(&mut changes, PolicyTextChangeKind::Unchanged, line);
            }
            continue;
        }
        for (other, shown) in [
            (ChangeTag::Insert, PolicyTextChangeKind::Removed),
            (ChangeTag::Delete, PolicyTextChangeKind::Added),
        ] {
            for (kind, line, _) in group {
                if *kind != other {
                    push_line(&mut changes, shown, line);
                }
            }
        }
    }
    changes
}

/// Which of the changed blank lines in `candidates`, in order, leave the text reading as `read`: undoing them in the later text
/// gives the same headings, paragraphs, lists, tables and code.
fn blank_lines_without_effect(
    runs: &[(ChangeTag, Vec<&str>)],
    candidates: &[usize],
    read: &[Block],
    readings: &mut usize,
) -> Vec<usize> {
    if candidates.is_empty() || *readings == 0 {
        return Vec::new();
    }
    *readings -= 1;
    let undone = runs
        .iter()
        .enumerate()
        .filter(|(index, (kind, _))| match kind {
            ChangeTag::Equal => true,
            ChangeTag::Insert => candidates.binary_search(index).is_err(),
            ChangeTag::Delete => candidates.binary_search(index).is_ok(),
        })
        .flat_map(|(_, (_, lines))| lines.iter().copied())
        .collect::<Vec<_>>()
        .join("\n");
    if blocks(&undone) == read {
        return candidates.to_vec();
    }
    if candidates.len() == 1 {
        return Vec::new();
    }
    let (first, second) = candidates.split_at(candidates.len() / 2);
    let mut unread = blank_lines_without_effect(runs, first, read, readings);
    unread.extend(blank_lines_without_effect(runs, second, read, readings));
    unread
}

/// Adds `text` to the last change when that is of the same kind, else as a change of its own.
fn push_line(changes: &mut Vec<PolicyTextChange>, kind: PolicyTextChangeKind, text: &str) {
    match changes.last_mut() {
        Some(last) if last.kind == kind => {
            last.text.push('\n');
            last.text.push_str(text);
        }
        _ => changes.push(PolicyTextChange {
            kind,
            text: text.to_owned(),
        }),
    }
}

#[utoipa::path(
    get, path="/api/program/policies/{id}/revisions/{revision}/export", operation_id="exportProgramPolicyRevision",
    params(("id"=String,Path,description="Policy ID"),("revision"=String,Path,description="Approved revision")),
    responses(
        (status=200,description="Markdown document with the policy text and its approval record",content_type="text/markdown",body=String),
        (status=400,description="Invalid policy ID or revision",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy or revision unavailable in this scope",body=ApiError),
        (status=409,description="Revision not approved",body=ApiError),
        (status=500,description="Revision could not be read",body=ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let number = revision_number(&number)?;
    require_policy(&mut tx, &member, id, false).await?;
    let saved = revision(&mut tx, &member, id, number).await?;
    let pictures = revision_pictures(&mut tx, &member.workspace_id, &saved).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if !saved
        .review
        .as_ref()
        .is_some_and(|review| review.decision == PolicyReviewDecision::Approved)
    {
        return Err(errors::conflict(ErrorCode::RevisionNotApproved));
    }
    let file_name = format!("policy-{id}-revision-{number}.md");
    Ok(open_compliance_core::attachment::response(
        "text/markdown; charset=utf-8",
        &file_name,
        pictures.embedded_in(&document(&saved)),
    ))
}

pub(super) fn state_label(state: PolicyLifecycleState) -> &'static str {
    match state {
        PolicyLifecycleState::Draft => "Draft",
        PolicyLifecycleState::InReview => "In review",
        PolicyLifecycleState::ChangesRequested => "Changes requested",
        PolicyLifecycleState::Approved => "Approved, not yet in force",
        PolicyLifecycleState::InForce => "In force",
        PolicyLifecycleState::Superseded => "Superseded",
        PolicyLifecycleState::Retired => "Retired",
    }
}

fn document(saved: &PolicyRevision) -> String {
    let mut record = vec![
        format!("- Policy: {}", saved.policy_id),
        format!("- Revision: {}", saved.revision),
        format!("- State: {}", state_label(saved.state)),
        format!(
            "- Author: {}, {}",
            saved.created_by.name_or_id(),
            timestamp(saved.created_at)
        ),
    ];
    if let Some(change) = &saved.change {
        record.push(format!(
            "- Change: {}{}",
            change.class.as_str(),
            change
                .reason
                .as_deref()
                .map(|reason| format!(" ({reason})"))
                .unwrap_or_default()
        ));
    }
    if let Some(review) = &saved.review {
        record.push(format!(
            "- Approved by: {}, {}",
            review.reviewed_by.name_or_id(),
            timestamp(review.reviewed_at)
        ));
        if review.single_operator {
            record.push("- Independent approver: none (approved by the author)".to_owned());
        }
        record.push(format!("- Approval reason: {}", review.reason));
    }
    if let Some(publication) = &saved.publication {
        record.push(format!(
            "- Effective from: {}",
            date(publication.effective_from)
        ));
        if let Some(next) = publication.next_review_on {
            record.push(format!("- Next review: {}", date(next)));
        }
        if let Some(previous) = publication.supersedes_revision {
            record.push(format!("- Supersedes revision: {previous}"));
        }
        if !publication.approval_recorded {
            record.push(
                "- Approval record: not recorded (published before approval records were kept)"
                    .to_owned(),
            );
        }
    }
    let (title, content) = whole(&saved.title, &saved.content, saved.second_text.as_ref());
    format!(
        "# {}\n\n## Approval record\n\n{}\n\n## Policy text\n\n{}\n",
        title,
        record.join("\n"),
        content
    )
}
