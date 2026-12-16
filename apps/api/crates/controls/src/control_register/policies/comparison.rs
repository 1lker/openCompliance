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
    require_policy, revision, revision_number, summary,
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

#[derive(Serialize, ToSchema, PartialEq, Debug)]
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
    let changes = line_changes(&from.content, &to.content);
    Ok(Json(PolicyComparison {
        access: member,
        from,
        to,
        changes,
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
    let shipped = policy_templates::find(&template.id)?.ok_or_else(not_found)?;
    let current = revision(&mut tx, &member, id, policy.current_revision).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let changes = line_changes(&current.content, &shipped.content);
    Ok(Json(PolicyTemplateComparison {
        access: member,
        revision: current,
        template,
        changes,
    }))
}

fn line_changes(before: &str, after: &str) -> Vec<PolicyTextChange> {
    let before_lines: Vec<&str> = before.split('\n').collect();
    let after_lines: Vec<&str> = after.split('\n').collect();
    let mut changes: Vec<PolicyTextChange> = Vec::new();
    for change in TextDiff::from_slices(&before_lines, &after_lines).iter_all_changes() {
        let kind = match change.tag() {
            ChangeTag::Equal => PolicyTextChangeKind::Unchanged,
            ChangeTag::Insert => PolicyTextChangeKind::Added,
            ChangeTag::Delete => PolicyTextChangeKind::Removed,
        };
        let line = change.value();
        match changes.last_mut() {
            Some(last) if last.kind == kind => {
                last.text.push('\n');
                last.text.push_str(line);
            }
            _ => changes.push(PolicyTextChange {
                kind,
                text: line.to_owned(),
            }),
        }
    }
    changes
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
        document(&saved),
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
            "- Author: {} at {}",
            saved.created_by_member_id,
            saved.created_at.to_rfc3339()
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
            "- Approved by: {} at {}",
            review.reviewed_by_member_id,
            review.reviewed_at.to_rfc3339()
        ));
        if review.single_operator {
            record.push("- Independent approver: none (approved by the author)".to_owned());
        }
        record.push(format!("- Approval reason: {}", review.reason));
    }
    if let Some(publication) = &saved.publication {
        record.push(format!("- Effective from: {}", publication.effective_from));
        if let Some(next) = publication.next_review_on {
            record.push(format!("- Next review: {next}"));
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
    format!(
        "# {}\n\n## Approval record\n\n{}\n\n## Policy text\n\n{}\n",
        saved.title,
        record.join("\n"),
        saved.content
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_changes_group_added_and_removed_paragraphs() {
        let changes = line_changes(
            "Keep this.\nOld rule.\nTail.",
            "Keep this.\nNew rule.\nTail.",
        );
        let kinds: Vec<_> = changes.iter().map(|change| &change.kind).collect();
        assert_eq!(
            kinds,
            [
                &PolicyTextChangeKind::Unchanged,
                &PolicyTextChangeKind::Removed,
                &PolicyTextChangeKind::Added,
                &PolicyTextChangeKind::Unchanged
            ]
        );
        assert_eq!(changes[1].text, "Old rule.");
        assert_eq!(changes[2].text, "New rule.");
    }
}
