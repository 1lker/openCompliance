use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use open_compliance_core::invalid_field::{InField, invalid_field, missing_field, refused_body};
use open_compliance_core::trust_center_is_public_sql;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    ControlQuery, PAGE_SIZE, invalid, not_found, policy_templates, positive_id, responsibilities,
    text,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    errors, limits,
    people::{self, NamesPeople, PersonRef, person_json, person_sql},
    valid_id,
};

pub mod acknowledgement_links;
pub mod acknowledgements;
pub mod audience;
pub mod comparison;
pub mod distribution;
pub mod exceptions;
pub mod governance;
pub mod import;
pub mod links;
pub mod pdf;
pub mod pictures;
pub mod requests;
pub mod roster;
pub mod second_text;
pub mod signatures;
pub mod timeline;
pub mod transitions;

pub use open_compliance_parsers::control_register::policies::{CONTENT_MAX, allowed_content_char};
use second_text::{SecondText, second_text_sql};
/// Longest policy title, in Unicode characters.
pub const TITLE_MAX: usize = super::TITLE_MAX;
/// Maximum number of target identifiers accepted in one batch audience or reminder request.
pub const MAX_BATCH_IDS: usize = 500;
/// A copied or mailed acknowledgement link is valid for this many days.
pub const ACKNOWLEDGEMENT_LINK_DAYS: i32 = 30;

fn revision_select_body() -> String {
    let independent =
        crate::independence::predicate("draft.workspace_id", "writers.actor", "$4::text");
    format!(concat!("draft.policy_id::text AS policy_id,draft.revision,draft.title,draft.content,
    draft.outdated_language,draft.created_at,draft.created_by_member_id,lifecycle.state,",
    second_text_sql!("draft"), " AS second_text,",
    person_sql!("draft.workspace_id", "draft.created_by_member_id"), " AS created_by,
    COALESCE((
        WITH editors AS (
            SELECT edited_by_member_id AS actor FROM program_policy_draft_edits
            WHERE (workspace_id,policy_id,revision)=(draft.workspace_id,draft.policy_id,draft.revision)
        )
        SELECT jsonb_agg(actor ORDER BY actor) FROM (
            SELECT actor FROM editors
            UNION
            SELECT $4::text WHERE EXISTS (
                SELECT 1 FROM (
                    SELECT draft.created_by_member_id AS actor
                    UNION ALL SELECT actor FROM editors
                ) writers
                WHERE writers.actor LIKE 'service:%' AND NOT {independent}
            )
        ) responsible
    ), '[]'::jsonb) AS edited_by_member_ids,
    (SELECT count(*)::int FROM program_policy_draft_edits edit
     WHERE (edit.workspace_id,edit.policy_id,edit.revision)=(draft.workspace_id,draft.policy_id,draft.revision)) AS draft_edits,
    COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'person',", person_sql!("participant.workspace_id", "participant.member_id"), ",
            'duty',participant.duty,'decision',vote.decision,'decidedAt',vote.voted_at,
            'reason',vote.reason,'singleOperator',vote.single_operator,
            'requestId',request.id::text,'signedAt',signature.signed_at
        ) ORDER BY participant.assigned_at,participant.member_id)
        FROM policy_participants participant
        LEFT JOIN policy_votes vote USING (workspace_id,policy_id,revision,duty,member_id)
        LEFT JOIN document_signature_requests request ON participant.duty='signatory'
          AND request.document_kind='policy' AND request.document_id=participant.policy_id::text
          AND (request.workspace_id,request.revision,request.member_id)=
              (participant.workspace_id,participant.revision,participant.member_id)
        LEFT JOIN document_signatures signature ON (signature.workspace_id,signature.request_id)=(request.workspace_id,request.id)
        WHERE (participant.workspace_id,participant.policy_id,participant.revision)=(draft.workspace_id,draft.policy_id,draft.revision)
    ), '[]'::jsonb) AS participants,
    CASE WHEN draft.change_class IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'class',draft.change_class,'reason',draft.change_reason
    ) END AS change,
    CASE WHEN submission.revision IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'submittedAt',submission.submitted_at,'submittedByMemberId',submission.submitted_by_member_id,
        'submittedBy',", person_sql!("draft.workspace_id", "submission.submitted_by_member_id"), "
    ) END AS submission,
    CASE WHEN review.revision IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'decision',review.decision,'reason',review.reason,'reviewedAt',review.reviewed_at,'reviewedByMemberId',review.reviewed_by_member_id,
        'reviewedBy',", person_sql!("draft.workspace_id", "review.reviewed_by_member_id"), ",
        'singleOperator',review.single_operator
    ) END AS review,
    CASE WHEN publication.revision IS NULL THEN 'null'::jsonb ELSE jsonb_build_object(
        'publishedAt',publication.published_at,'publishedByMemberId',publication.published_by_member_id,
        'publishedBy',", person_sql!("draft.workspace_id", "publication.published_by_member_id"), ",
        'effectiveFrom',publication.effective_from,
        'nextReviewOn',CASE
            WHEN lifecycle.state IN ('in_force','approved') THEN
                program_policy_next_review_on(
                    publication.effective_from,
                    publication.next_review_on,
                    publication.explicit_next_review,
                    latest_periodic.reviewed_at,
                    latest_periodic.next_review_on,
                    COALESCE(latest_periodic.explicit_next_review,false),
                    policy.review_interval_months
                )
            ELSE publication.next_review_on
        END,
        'supersedesRevision',publication.supersedes_revision,'approvalRecorded',publication.approval_recorded
    ) END AS publication
    FROM program_policy_revisions draft
    JOIN program_policies policy
      ON (policy.workspace_id,policy.id)=(draft.workspace_id,draft.policy_id)
    JOIN program_policy_revision_lifecycle lifecycle
      ON (lifecycle.workspace_id,lifecycle.policy_id,lifecycle.revision)=(draft.workspace_id,draft.policy_id,draft.revision)
    LEFT JOIN program_policy_submissions submission
      ON (submission.workspace_id,submission.policy_id,submission.revision)=(draft.workspace_id,draft.policy_id,draft.revision)
    LEFT JOIN program_policy_reviews review
      ON (review.workspace_id,review.policy_id,review.revision)=(draft.workspace_id,draft.policy_id,draft.revision)
    LEFT JOIN program_policy_publications publication
      ON (publication.workspace_id,publication.policy_id,publication.revision)=(draft.workspace_id,draft.policy_id,draft.revision)
    LEFT JOIN LATERAL (
        SELECT periodic.reviewed_at,periodic.next_review_on,periodic.explicit_next_review
        FROM program_policy_periodic_reviews periodic
        WHERE (periodic.workspace_id,periodic.policy_id,periodic.revision)=(draft.workspace_id,draft.policy_id,draft.revision)
        ORDER BY periodic.id DESC LIMIT 1
    ) latest_periodic ON TRUE
    WHERE draft.workspace_id=$1 AND draft.policy_id=$2"), independent=independent)
}
const SUMMARY_SELECT: &str = concat!("SELECT policy.id::text AS id,head.title,head.revision AS current_revision,
    head_state.state AS current_state,
    publication.revision AS latest_published_revision,publication.published_at AS last_published_at,
    policy.created_at,policy.created_by_member_id,policy.owner_member_id,",
    person_sql!("policy.workspace_id", "policy.owner_member_id"), " AS owner,",
    person_sql!("policy.workspace_id", "policy.created_by_member_id"), " AS created_by,
    policy.review_interval_months,
    CASE WHEN policy.template_id IS NULL THEN NULL
         ELSE json_build_object('id',policy.template_id,'version',policy.template_version,'language',policy.template_language) END AS template,
    schedule.in_force_revision,schedule.effective_from,schedule.next_review_on,
    COALESCE(schedule.review_due,false) AS review_due,policy.retired_at,
    (SELECT CASE WHEN NOT chosen.automatic_updates
                  AND chosen.revision IS DISTINCT FROM schedule.in_force_revision THEN 'waiting'
                 WHEN ", trust_center_is_public_sql!("policy.workspace_id"), "
                 THEN CASE WHEN chosen.automatic_updates THEN 'automatic' ELSE 'manual' END
                 WHEN chosen.automatic_updates THEN 'hidden_automatic' ELSE 'hidden_manual' END
       FROM trust_center_policies chosen
      WHERE (chosen.workspace_id,chosen.policy_id)=(policy.workspace_id,policy.id)
        AND chosen.withdrawn_at IS NULL) AS trust_center
    FROM program_policies policy
    JOIN LATERAL (
        SELECT revision,title FROM program_policy_revisions
        WHERE (workspace_id,policy_id)=(policy.workspace_id,policy.id) ORDER BY revision DESC LIMIT 1
    ) head ON TRUE
    JOIN program_policy_revision_lifecycle head_state
      ON (head_state.workspace_id,head_state.policy_id,head_state.revision)=(policy.workspace_id,policy.id,head.revision)
    LEFT JOIN LATERAL (
        SELECT revision,published_at FROM program_policy_publications
        WHERE (workspace_id,policy_id)=(policy.workspace_id,policy.id) ORDER BY revision DESC LIMIT 1
    ) publication ON TRUE
    LEFT JOIN program_policy_review_schedule schedule
      ON (schedule.workspace_id,schedule.policy_id)=(policy.workspace_id,policy.id)
    WHERE policy.workspace_id=$1");

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatePolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    #[schema(max_length = 160)]
    title: String,
    /// Plain text, up to 16,000 Unicode characters.
    #[schema(max_length = 16000)]
    content: String,
    /// The shipped starter template and the version of it the draft was started from. The version
    /// must be the one this release ships.
    #[serde(default)]
    template: Option<TemplateStart>,
    /// The same policy in a second language, when it has one.
    #[serde(default)]
    second_text: Option<SecondText>,
    /// Refuse the draft when the library already holds a policy from this template that is not retired.
    #[serde(default)]
    only_if_new: bool,
}

/// The starter template a new policy draft is started from.
#[derive(Deserialize, ToSchema, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateStart {
    id: String,
    #[schema(minimum = 1)]
    version: i32,
    /// The language of the template text the draft was started from; English when left out.
    #[serde(default = "base_language")]
    #[schema(required = false)]
    language: String,
}

fn base_language() -> String {
    policy_templates::BASE_LANGUAGE.to_owned()
}

/// The starter template a policy was started from, and the version this release ships of it.
#[derive(Deserialize, Serialize, ToSchema, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTemplateOrigin {
    id: String,
    /// The template version the policy was started from.
    version: i32,
    /// The language of the template text the policy was started from.
    language: String,
    /// The template's title in that language in this release; null when this release no longer
    /// ships the template in that language.
    #[serde(default)]
    #[schema(required = true)]
    title: Option<String>,
    /// The version this release ships; null when `title` is. Higher than `version` when a newer
    /// template text is available to compare.
    #[serde(default)]
    #[schema(required = true)]
    latest_version: Option<i32>,
}

impl PolicyTemplateOrigin {
    fn annotate(&mut self) -> Result<(), AppError> {
        let shipped = policy_templates::find(&self.id)?;
        let text = shipped.and_then(|template| template.text(&self.language));
        self.latest_version = text
            .is_some()
            .then_some(shipped)
            .flatten()
            .and_then(|template| i32::try_from(template.version).ok());
        self.title = text.map(|text| text.title.to_owned());
        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevisePolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    expected_revision: i32,
    #[schema(max_length = 160)]
    title: String,
    /// Plain text, up to 16,000 Unicode characters.
    #[schema(max_length = 16000)]
    content: String,
    /// Material changes require re-acknowledgement; minor changes need a reason.
    /// Optional while no revision of this policy has been published, or when editing a draft in place.
    #[serde(default)]
    change_class: Option<PolicyChangeClass>,
    #[serde(default)]
    #[schema(max_length = 2000)]
    change_reason: Option<String>,
    /// When true, updates the current unpublished draft revision in place without bumping the revision number.
    #[serde(default)]
    in_place: bool,
    /// The revision's `draftEdits` as the editor read it. An in-place save keeps the revision number, so this shows
    /// that someone saved the draft in between: the save is then refused with `revision_changed`. Required for an
    /// in-place save once the draft was saved in place, unless `startedFrom` names the text that was read.
    #[serde(default)]
    expected_draft_edits: Option<i32>,
    /// The title and text the editor started from, for clients that do not send `expectedDraftEdits`. A change to only
    /// the change class or its reason in between goes unnoticed.
    #[serde(default)]
    started_from: Option<StartedFrom>,
    /// The text in the second language. Left out, the policy keeps the one it has.
    #[serde(default)]
    second_text: Option<SecondText>,
    /// Goes back to one text. Not together with `secondText`.
    #[serde(default)]
    remove_second_text: bool,
    /// `true`: the author read both texts and they say the same, so neither is marked as possibly outdated.
    /// `false`: the texts were changed apart from each other, by two people at once, and nobody compared them, so
    /// a changed pair stays marked. Left out: changing the marked text, or both, clears the mark.
    #[serde(default)]
    texts_match: Option<bool>,
}

impl RevisePolicy {
    fn second_text_change(&self) -> Result<SecondTextChange, AppError> {
        let text = self
            .second_text
            .clone()
            .map(SecondText::normalized)
            .transpose()?;
        if text.is_some() && self.remove_second_text {
            return Err(invalid());
        }
        Ok(SecondTextChange {
            text,
            remove: self.remove_second_text,
            texts_match: self.texts_match,
        })
    }
}

/// What a saved draft asks for its second text. The default asks for nothing.
#[derive(Default, PartialEq, Eq)]
struct SecondTextChange {
    text: Option<SecondText>,
    remove: bool,
    texts_match: Option<bool>,
}

impl SecondTextChange {
    /// The second text after the change, and which text it leaves possibly outdated.
    fn apply(
        &self,
        before: &PolicyRevision,
        title: &str,
        content: &str,
    ) -> (Option<SecondText>, Option<String>) {
        let next = if self.remove {
            None
        } else {
            self.text.clone().or_else(|| before.second_text.clone())
        };
        let outdated = second_text::outdated_after(
            (
                &before.title,
                &before.content,
                before.second_text.as_ref(),
                before.outdated_language.as_deref(),
            ),
            (title, content, next.as_ref()),
            self.texts_match,
        );
        (next, outdated)
    }

    /// Adds what was asked to a request's fingerprint. A request that asks for nothing keeps the
    /// fingerprint it had before policies could have two texts.
    fn fingerprint(&self, request: &mut serde_json::Value) {
        if let Some(text) = &self.text {
            request["secondText"] = serde_json::json!(text);
        }
        if self.remove {
            request["removeSecondText"] = true.into();
        }
        if let Some(texts_match) = self.texts_match {
            request["textsMatch"] = texts_match.into();
        }
    }
}

/// Title and content of a draft as its editor read them.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartedFrom {
    #[schema(max_length = 160)]
    title: String,
    #[schema(max_length = 16000)]
    content: String,
    /// The second text, when the draft had one.
    #[serde(default)]
    second_text: Option<SecondText>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, ToSchema, Clone, Copy, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PolicyChangeClass {
    Material,
    Minor,
}

impl PolicyChangeClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Material => "material",
            Self::Minor => "minor",
        }
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, ToSchema, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PolicyChange {
    pub class: PolicyChangeClass,
    #[schema(required = true)]
    pub reason: Option<String>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, sqlx::Type, ToSchema, Clone, Copy, Debug)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "policy_review_decision", rename_all = "snake_case")]
pub enum PolicyReviewDecision {
    Approved,
    ChangesRequested,
}

/// Computed by the server from reviews, publications and effective dates.
#[derive(Serialize, Deserialize, sqlx::Type, ToSchema, PartialEq, Eq, Clone, Copy, Debug)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "policy_lifecycle_state", rename_all = "snake_case")]
pub enum PolicyLifecycleState {
    Draft,
    InReview,
    ChangesRequested,
    Approved,
    InForce,
    Superseded,
    Retired,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicyReview {
    decision: PolicyReviewDecision,
    reason: String,
    reviewed_at: DateTime<Utc>,
    reviewed_by_member_id: String,
    /// The approver by display name.
    reviewed_by: PersonRef,
    /// True when the author approved their own revision without an independent approver.
    single_operator: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicySubmission {
    submitted_at: DateTime<Utc>,
    submitted_by_member_id: String,
    submitted_by: PersonRef,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicyPublication {
    published_at: DateTime<Utc>,
    published_by_member_id: String,
    published_by: PersonRef,
    effective_from: NaiveDate,
    #[schema(required = true)]
    next_review_on: Option<NaiveDate>,
    #[schema(required = true)]
    supersedes_revision: Option<i32>,
    /// False for revisions published before approvals recorded effective dates and independence.
    approval_recorded: bool,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicyRevision {
    policy_id: String,
    revision: i32,
    title: String,
    content: String,
    /// The same policy in a second language; absent for a policy with one text.
    #[sqlx(json(nullable))]
    #[serde(skip_serializing_if = "Option::is_none")]
    second_text: Option<SecondText>,
    /// The language whose text may no longer match the other, because only the other was changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    outdated_language: Option<String>,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
    /// The author by display name.
    #[sqlx(json)]
    created_by: PersonRef,
    /// In-place editors, including the viewer if their service account wrote or
    /// edited this revision. The app and approval guard use the same list.
    #[sqlx(json)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    edited_by_member_ids: Vec<String>,
    /// How many times this revision's text was saved in place. With the revision number it names the exact text.
    draft_edits: i32,
    #[sqlx(json)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    participants: Vec<signatures::Participant>,
    state: PolicyLifecycleState,
    #[sqlx(json)]
    #[schema(required = true)]
    change: Option<PolicyChange>,
    #[sqlx(json)]
    #[schema(required = true)]
    submission: Option<PolicySubmission>,
    #[sqlx(json)]
    #[schema(required = true)]
    review: Option<PolicyReview>,
    #[sqlx(json)]
    #[schema(required = true)]
    publication: Option<PolicyPublication>,
}

/// How a published policy stands on the public Trust Center, and what a new revision does to it there.
#[derive(Clone, Copy, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
enum TrustCenterPublication {
    /// The page shows the revision in force, and a new one becomes public on its own.
    Automatic,
    /// The page shows it until a new revision takes effect; that one waits for a member to publish it.
    Manual,
    /// The page does not show it: the revision in force waits for a member to publish it.
    Waiting,
    /// Published as `automatic`, while visitors see nothing because the whole page is hidden.
    HiddenAutomatic,
    /// Published as `manual`, while visitors see nothing because the whole page is hidden.
    HiddenManual,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PolicySummary {
    id: String,
    title: String,
    current_revision: i32,
    current_state: PolicyLifecycleState,
    #[schema(required = true)]
    latest_published_revision: Option<i32>,
    #[schema(required = true)]
    last_published_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
    owner_member_id: String,
    /// The owner by display name.
    #[sqlx(json)]
    owner: PersonRef,
    #[sqlx(json)]
    created_by: PersonRef,
    #[schema(required = true)]
    review_interval_months: Option<i32>,
    /// The starter template this policy was started from; absent for a policy written from scratch.
    #[sqlx(json(nullable))]
    #[serde(skip_serializing_if = "Option::is_none")]
    template: Option<PolicyTemplateOrigin>,
    #[schema(required = true)]
    in_force_revision: Option<i32>,
    #[schema(required = true)]
    effective_from: Option<NaiveDate>,
    #[schema(required = true)]
    next_review_on: Option<NaiveDate>,
    /// True from the day after the next review date (UTC) while a revision is in force.
    review_due: bool,
    #[schema(required = true)]
    retired_at: Option<DateTime<Utc>>,
    /// How the policy is published on the public Trust Center; null while it is not.
    #[schema(required = true)]
    trust_center: Option<TrustCenterPublication>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyPage {
    access: Member,
    policies: Vec<PolicySummary>,
    #[schema(required = true)]
    next_before: Option<String>,
    /// Distinct owners across all policies in the workspace, for the register Owner filter.
    #[serde(default)]
    owners: Vec<PersonRef>,
    /// Acknowledgements of the revision in force of each listed policy that has one: who it is assigned to now and
    /// how many of them acknowledged it. The same counts as the policy's row in Required policies.
    acknowledgements: Vec<PolicyAcknowledgementCount>,
}

/// Acknowledgements of one listed policy's revision in force.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAcknowledgementCount {
    policy_id: String,
    revision: i32,
    assigned: i64,
    acknowledged: i64,
}

impl NamesPeople for PolicyPage {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut refs: Vec<&mut PersonRef> = self.owners.iter_mut().collect();
        for policy in &mut self.policies {
            refs.push(&mut policy.owner);
            refs.push(&mut policy.created_by);
        }
        refs
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDetail {
    access: Member,
    policy: PolicySummary,
    current_revision: PolicyRevision,
    #[schema(required = true)]
    last_published_revision: Option<PolicyRevision>,
    #[schema(required = true)]
    in_force_revision: Option<PolicyRevision>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRevisionPage {
    access: Member,
    revisions: Vec<PolicyRevision>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct PolicyRevisionResponse {
    access: Member,
    revision: PolicyRevision,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyListQuery {
    before: Option<String>,
    q: Option<String>,
    state: Option<String>,
    owner: Option<String>,
    review: Option<String>,
}

pub(crate) struct PolicyListFilters {
    states: Vec<String>,
    owners: Vec<String>,
    reviews: Vec<String>,
}

fn parse_csv_filter<F>(raw: Option<&str>, validate: F) -> Result<Vec<String>, AppError>
where
    F: Fn(&str) -> bool,
{
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut values = Vec::new();
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() || !validate(item) {
            return Err(invalid());
        }
        if !values.iter().any(|existing| existing == item) {
            values.push(item.to_owned());
        }
    }
    if values.len() > 30 {
        return Err(invalid());
    }
    Ok(values)
}

#[utoipa::path(
    get, path="/api/program/policies", operation_id="listProgramPolicies",
    params(
        ("before"=Option<String>,Query,description="Use nextBefore from the preceding page"),
        ("q"=Option<String>,Query,description="Case-insensitive text search across policy titles"),
        ("state"=Option<String>,Query,description="Comma-separated lifecycle states: draft, in_review, changes_requested, approved, in_force, superseded, retired. in_force matches every policy with an in-force revision even when a newer draft exists."),
        ("owner"=Option<String>,Query,description="Comma-separated owner member IDs"),
        ("review"=Option<String>,Query,description="Comma-separated review schedule buckets: overdue, scheduled, none")
    ),
    responses(
        (status=200,description="Up to 30 policy summaries in the operator workspace",body=PolicyPage),
        (status=400,description="Invalid cursor, search or filter",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policies unavailable in this scope",body=ApiError),
        (status=500,description="Policies could not be read",body=ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PolicyListQuery>, QueryRejection>,
) -> Result<Json<PolicyPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if search.is_some_and(|value| value.contains('\0') || value.chars().count() > TITLE_MAX) {
        return Err(invalid());
    }
    let filters = PolicyListFilters {
        states: parse_csv_filter(query.state.as_deref(), |value| {
            matches!(
                value,
                "draft"
                    | "in_review"
                    | "changes_requested"
                    | "approved"
                    | "in_force"
                    | "superseded"
                    | "retired"
            )
        })?,
        owners: parse_csv_filter(query.owner.as_deref(), valid_id)?,
        reviews: parse_csv_filter(query.review.as_deref(), |value| {
            matches!(value, "overdue" | "scheduled" | "none")
        })?,
    };
    let page = summaries(&mut tx, &member, before, search, &filters).await?;
    let acknowledgements = page.acknowledgements(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page.into_page(member, acknowledgements)))
}

pub(crate) struct PolicySummaries {
    policies: Vec<PolicySummary>,
    next_before: Option<String>,
    owners: Vec<PersonRef>,
}

impl PolicySummaries {
    /// Acknowledgement counts of each listed policy's revision in force; zero when nobody is assigned.
    async fn acknowledgements(
        &self,
        connection: &mut PgConnection,
        member: &Member,
    ) -> Result<Vec<PolicyAcknowledgementCount>, AppError> {
        let mut targets = Vec::new();
        for policy in &self.policies {
            if let Some(revision) = policy.in_force_revision {
                targets.push((positive_id(&policy.id)?, revision));
            }
        }
        let counts = links::in_force_acknowledgement_counts(connection, member, &targets).await?;
        Ok(targets
            .iter()
            .map(|&(policy, revision)| {
                let found = counts.get(&(policy, revision)).copied().unwrap_or_default();
                PolicyAcknowledgementCount {
                    policy_id: policy.to_string(),
                    revision,
                    assigned: found.assigned,
                    acknowledged: found.acknowledged,
                }
            })
            .collect())
    }

    fn into_page(
        self,
        access: Member,
        acknowledgements: Vec<PolicyAcknowledgementCount>,
    ) -> PolicyPage {
        let mut page = PolicyPage {
            access,
            policies: self.policies,
            next_before: self.next_before,
            owners: self.owners,
            acknowledgements,
        };
        people::as_seen_by(page.access.role, [&mut page]);
        page
    }
}

/// Pages policy summaries newest first; `search` matches titles.
pub(crate) async fn summaries(
    connection: &mut PgConnection,
    member: &Member,
    before: Option<i64>,
    search: Option<&str>,
    filters: &PolicyListFilters,
) -> Result<PolicySummaries, AppError> {
    let mut policies = sqlx::query_as::<_, PolicySummary>(sqlx::AssertSqlSafe(format!(
        "{SUMMARY_SELECT} AND ($2::bigint IS NULL OR policy.id<$2)
         AND ($4::text IS NULL OR strpos(lower(head.title), lower($4)) > 0)
         AND (
             cardinality($5::text[]) = 0
             OR head_state.state::text = ANY($5::text[])
             OR (schedule.in_force_revision IS NOT NULL AND 'in_force' = ANY($5::text[]))
         )
         AND (cardinality($6::text[]) = 0 OR policy.owner_member_id = ANY($6::text[]))
         AND (
             cardinality($7::text[]) = 0
             OR (schedule.next_review_on IS NOT NULL AND COALESCE(schedule.review_due, false) AND 'overdue' = ANY($7::text[]))
             OR (schedule.next_review_on IS NOT NULL AND NOT COALESCE(schedule.review_due, false) AND 'scheduled' = ANY($7::text[]))
             OR (schedule.next_review_on IS NULL AND 'none' = ANY($7::text[]))
         )
         ORDER BY policy.id DESC LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(search)
    .bind(&filters.states)
    .bind(&filters.owners)
    .bind(&filters.reviews)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let owners =
        sqlx::query_scalar::<_, sqlx::types::Json<PersonRef>>(sqlx::AssertSqlSafe(format!(
            "SELECT {owner} FROM (
            SELECT DISTINCT policy.workspace_id, policy.owner_member_id
            FROM program_policies policy
            WHERE policy.workspace_id = $1
        ) held
        ORDER BY held.owner_member_id",
            owner = person_json("held.workspace_id", "held.owner_member_id"),
        )))
        .bind(&member.workspace_id)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .map(|sqlx::types::Json(person)| person)
        .collect();
    let next_before = if policies.len() > PAGE_SIZE {
        policies.truncate(PAGE_SIZE);
        policies.last().map(|policy| policy.id.clone())
    } else {
        None
    };
    annotate_templates(&mut policies)?;
    Ok(PolicySummaries {
        policies,
        next_before,
        owners,
    })
}

#[utoipa::path(
    get, path="/api/program/policies/{id}", operation_id="getProgramPolicy",
    params(("id"=String,Path,description="Policy ID")),
    responses(
        (status=200,description="Current draft and retained last published revision, if any",body=PolicyDetail),
        (status=400,description="Invalid policy ID",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=500,description="Policy could not be read",body=ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<PolicyDetail>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    require_policy(&mut tx, &member, id, false).await?;
    let policy = summary(&mut tx, &member, id).await?;
    let current_revision = revision(&mut tx, &member, id, policy.current_revision).await?;
    let last_published_revision = match policy.latest_published_revision {
        Some(published) => Some(revision(&mut tx, &member, id, published).await?),
        None => None,
    };
    let in_force_revision = match policy.in_force_revision {
        Some(in_force) => Some(revision(&mut tx, &member, id, in_force).await?),
        None => None,
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyDetail {
        access: member,
        policy,
        current_revision,
        last_published_revision,
        in_force_revision,
    }))
}

#[utoipa::path(
    get, path="/api/program/policies/{id}/revisions", operation_id="listProgramPolicyRevisions",
    params(("id"=String,Path,description="Policy ID"),("before"=Option<String>,Query,description="Use nextBefore from the preceding page")),
    responses(
        (status=200,description="Up to 30 retained revisions, newest first",body=PolicyRevisionPage),
        (status=400,description="Invalid policy ID or revision cursor",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=500,description="Policy revisions could not be read",body=ApiError)
    )
)]
pub async fn history(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<PolicyRevisionPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(revision_number).transpose()?;
    require_policy(&mut tx, &member, id, false).await?;
    let mut revisions = sqlx::query_as::<_, PolicyRevision>(sqlx::AssertSqlSafe(format!(
        "SELECT {} AND ($3::integer IS NULL OR draft.revision<$3) ORDER BY draft.revision DESC LIMIT $5", revision_select_body()
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind(&member.member_id)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions
            .last()
            .map(|revision| revision.revision.to_string())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[utoipa::path(
    post, path="/api/program/policies", operation_id="createProgramPolicy",request_body=CreatePolicy,
    responses(
        (status=200,description="Original revision for an exact request",body=PolicyRevisionResponse),
        (status=201,description="Initial policy draft recorded",body=PolicyRevisionResponse),
        (status=400,description="Invalid policy fields",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy library unavailable in this scope",body=ApiError),
        (status=409,description="Request ID already used for different content, or onlyIfNew is set and the library holds a policy from the template (already_on_register)",body=ApiError),
        (status=500,description="Policy could not be saved",body=ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreatePolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(refused_body)?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (title, content) = normalize(&input.title, &input.content)?;
    let second = input
        .second_text
        .clone()
        .map(SecondText::normalized)
        .transpose()?;
    // A policy drafted from a template goes to the holder of the responsibility its main control
    // belongs to; any other policy, and a template nobody eligible stands behind, to its drafter.
    let mut owner = open_compliance_core::route_guard::record_writes::policy_owner();
    if let Some(id) = owner.as_deref() {
        governance::require_owner(&mut tx, &member.workspace_id, id)
            .await
            .map_err(|error| {
                if error.is_not_found() {
                    errors::invalid_code(ErrorCode::InvalidPolicyOwner)
                } else {
                    error
                }
            })?;
    }
    if let Some(start) = &input.template {
        let shipped = policy_templates::find(&start.id)?.ok_or_else(invalid)?;
        if i32::try_from(shipped.version).ok() != Some(start.version)
            || shipped.text(&start.language).is_none()
        {
            return Err(invalid());
        }
        owner = responsibilities::defaults::policy_owner(&mut tx, &member.workspace_id, shipped)
            .await?;
    }
    let (status, revision) = create_draft(
        &mut tx,
        &member,
        &input.request_id,
        (&title, &content, second.as_ref()),
        input.template.as_ref(),
        owner.as_deref(),
    )
    .await?;
    if let (true, StatusCode::CREATED, Some(start)) = (input.only_if_new, status, &input.template) {
        require_new_from_template(
            &mut tx,
            &member,
            positive_id(&revision.policy_id)?,
            &start.id,
        )
        .await?;
    }
    open_compliance_core::route_guard::record_writes::finish(
        &mut tx,
        &revision.policy_id,
        revision.revision,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
}

/// Refuses the policy `id` when the library holds another one from the template that is not retired. Two people who
/// finish the first setup at the same time take turns here, so the second finds the first's policy.
async fn require_new_from_template(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    template_id: &str,
) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('new-template-policy:' || $1, 0))")
        .bind(&member.workspace_id)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM program_policies
                        WHERE workspace_id=$1 AND id<>$2 AND template_id=$3 AND retired_at IS NULL)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(template_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if held {
        return Err(errors::conflict(ErrorCode::AlreadyOnRegister));
    }
    Ok(())
}

/// Records a new policy draft for `request_id` with its first revision, or answers the draft that
/// request already recorded when it carried the same title, text and template.
async fn create_draft(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    (title, content, second): (&str, &str, Option<&SecondText>),
    template: Option<&TemplateStart>,
    owner: Option<&str>,
) -> Result<(StatusCode, PolicyRevision), AppError> {
    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_policies (workspace_id,created_by_member_id,request_id,owner_member_id,template_id,template_version,template_language)
         VALUES ($1,$2,$3,$6,$4,$5,$7) ON CONFLICT (workspace_id,created_by_member_id,request_id) DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(template.map(|start| start.id.as_str()))
    .bind(template.map(|start| start.version))
    .bind(owner.unwrap_or(&member.member_id))
    .bind(template.map(|start| start.language.as_str()))
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let (status, revision) = if let Some(id) = created {
        (
            StatusCode::CREATED,
            insert_revision(
                &mut *connection,
                member,
                id,
                1,
                NewText {
                    title,
                    content,
                    second,
                    outdated: None,
                    creation_digest: second
                        .map(|_| creation_policy_digest(title, content, second))
                        .transpose()?,
                },
                None,
            )
            .await?,
        )
    } else {
        // Lock the policy row first in its own statement, then read `creation_digest` and
        // revision 1 together from a single post-lock snapshot after any concurrent in-place
        // edit commits (see `access::session_holder`).
        let (id, template_id, template_version, template_language): (
            i64,
            Option<String>,
            Option<i32>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT id,template_id,template_version,template_language FROM program_policies
             WHERE workspace_id=$1 AND created_by_member_id=$2 AND request_id=$3
             FOR SHARE",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(request_id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let saved_template = template_id
            .zip(template_version)
            .zip(template_language)
            .map(|((id, version), language)| TemplateStart {
                id,
                version,
                language,
            });
        if saved_template.as_ref() != template {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let (saved, saved_creation_digest) =
            revision_with_creation_digest(&mut *connection, member, id, 1).await?;
        let matches = if let Some(saved_digest) = saved_creation_digest {
            let incoming = creation_policy_digest(title, content, second)?;
            saved_digest.as_slice() == incoming.as_slice()
        } else {
            saved.title == title && saved.content == content && second.is_none()
        };
        if !matches {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, saved)
    };
    Ok((status, revision))
}

#[utoipa::path(
    post, path="/api/program/policies/{id}/revisions", operation_id="appendProgramPolicyRevision",
    params(("id"=String,Path,description="Policy ID")),request_body=RevisePolicy,
    responses(
        (status=200,description="Original draft for an exact retry",body=PolicyRevisionResponse),
        (status=201,description="New immutable draft revision",body=PolicyRevisionResponse),
        (status=400,description="Invalid input",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=404,description="Policy unavailable in this scope",body=ApiError),
        (status=409,description="Stale revision or conflicting request ID",body=ApiError),
        (status=500,description="Policy draft could not be saved",body=ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RevisePolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(refused_body)?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    let (title, content) = normalize(&input.title, &input.content)?;
    let optional_change = match input.change_class {
        Some(class) => Some(change(class, input.change_reason.as_deref())?),
        None => {
            if input.change_reason.is_some() {
                return Err(missing_field("changeClass"));
            }
            None
        }
    };
    let second_change = input.second_text_change()?;
    require_policy(&mut tx, &member, id, true).await?;
    let previous: Option<(i32, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT revision, creation_digest FROM program_policy_revisions
         WHERE workspace_id=$1 AND policy_id=$2 AND created_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let previous_edit: Option<(i32, Vec<u8>)> = sqlx::query_as(
        "SELECT revision, request_digest FROM program_policy_draft_edits
         WHERE workspace_id=$1 AND policy_id=$2 AND edited_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (status, revision) = if input.in_place {
        if previous.is_some() {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let digest = in_place_edit_digest(
            id,
            input.expected_revision,
            &title,
            &content,
            optional_change.as_ref(),
            &second_change,
        )?;
        if let Some((saved_rev, saved_digest)) = previous_edit {
            if saved_rev != input.expected_revision || saved_digest.as_slice() != digest.as_slice()
            {
                return Err(errors::conflict(ErrorCode::RequestIdReused));
            }
            (
                StatusCode::OK,
                revision(&mut tx, &member, id, saved_rev).await?,
            )
        } else {
            require_current(&mut tx, &member, id, input.expected_revision).await?;
            let current = revision(&mut tx, &member, id, input.expected_revision).await?;
            if current.state != PolicyLifecycleState::Draft {
                return Err(errors::conflict(ErrorCode::RevisionNotDraft));
            }
            require_read_edits(input.expected_draft_edits, &current)?;
            match &input.started_from {
                Some(read)
                    if read.title != current.title
                        || read.content != current.content
                        // A client that sends no second text keeps the saved one, so it has none to compare.
                        || ((second_change.text.is_some() || second_change.remove)
                            && read.second_text != current.second_text) =>
                {
                    return Err(errors::conflict(ErrorCode::RevisionChanged));
                }
                None if input.expected_draft_edits.is_none() && current.draft_edits > 0 => {
                    return Err(errors::invalid_code(ErrorCode::ExpectedDraftEditsRequired));
                }
                _ => {}
            }
            if current.revision == 1 && optional_change.is_some() {
                return Err(invalid_field("changeClass"));
            }
            let effective_change = match optional_change {
                Some(next_change) => Some(next_change),
                None => current.change.clone(),
            };
            let initial_creation_digest = if current.revision == 1 {
                creation_policy_digest(&current.title, &current.content, None)?
            } else {
                creation_revision_digest(
                    id,
                    current.revision - 1,
                    &current.title,
                    &current.content,
                    current.change.as_ref(),
                    &SecondTextChange::default(),
                )?
            };
            let (second, outdated) = second_change.apply(&current, &title, &content);
            // A revision that got a second text when it was recorded already holds the fingerprint
            // of that request, so the one worked out here is only for a revision without one.
            sqlx::query(
                "UPDATE program_policy_revisions
                 SET title = $4,
                     content = $5,
                     change_class = $6,
                     change_reason = $7,
                     creation_digest = COALESCE(creation_digest, $8),
                     text_language = $9, second_language = $10, second_title = $11,
                     second_content = $12, prevailing_language = $13, outdated_language = $14
                 WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(input.expected_revision)
            .bind(&title)
            .bind(&content)
            .bind(effective_change.as_ref().map(|c| c.class.as_str()))
            .bind(effective_change.as_ref().and_then(|c| c.reason.as_deref()))
            .bind(initial_creation_digest.as_slice())
            .bind(second.as_ref().map(|text| text.first_language.as_str()))
            .bind(second.as_ref().map(|text| text.language.as_str()))
            .bind(second.as_ref().map(|text| text.title.as_str()))
            .bind(second.as_ref().map(|text| text.content.as_str()))
            .bind(
                second
                    .as_ref()
                    .map(|text| text.prevailing_language.as_str()),
            )
            .bind(outdated)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            sqlx::query(
                "INSERT INTO program_policy_draft_edits
                     (workspace_id, policy_id, revision, edited_by_member_id, request_id, request_digest)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(input.expected_revision)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .bind(digest.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            record_event(
                &mut tx,
                &member,
                id,
                input.expected_revision,
                "policy_revision_recorded",
            )
            .await?;
            (
                StatusCode::OK,
                revision(&mut tx, &member, id, input.expected_revision).await?,
            )
        }
    } else if previous_edit.is_some() {
        return Err(errors::conflict(ErrorCode::RequestIdReused));
    } else if let Some((saved_rev, saved_creation_digest)) = previous {
        let saved = revision(&mut tx, &member, id, saved_rev).await?;
        let matches = if let Some(saved_digest) = saved_creation_digest {
            let incoming = creation_revision_digest(
                id,
                input.expected_revision,
                &title,
                &content,
                optional_change.as_ref(),
                &second_change,
            )?;
            saved.revision - 1 == input.expected_revision
                && saved_digest.as_slice() == incoming.as_slice()
        } else {
            saved.revision - 1 == input.expected_revision
                && saved.title == title
                && saved.content == content
                && saved.change == optional_change
                && second_change == SecondTextChange::default()
        };
        if !matches {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, saved)
    } else {
        require_current(&mut tx, &member, id, input.expected_revision).await?;
        if input.expected_draft_edits.is_some() {
            let current = revision(&mut tx, &member, id, input.expected_revision).await?;
            require_read_edits(input.expected_draft_edits, &current)?;
        }
        let has_published: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM program_policy_publications
                 WHERE workspace_id = $1 AND policy_id = $2
             )",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if has_published && optional_change.is_none() {
            return Err(missing_field("changeClass"));
        }
        let current = revision(&mut tx, &member, id, input.expected_revision).await?;
        let (second, outdated) = second_change.apply(&current, &title, &content);
        let creation_digest = if second.is_some() || second_change != SecondTextChange::default() {
            Some(creation_revision_digest(
                id,
                input.expected_revision,
                &title,
                &content,
                optional_change.as_ref(),
                &second_change,
            )?)
        } else {
            None
        };
        let next = input
            .expected_revision
            .checked_add(1)
            .ok_or_else(|| errors::conflict(ErrorCode::RevisionLimitReached))?;
        (
            StatusCode::CREATED,
            insert_revision(
                &mut tx,
                &member,
                id,
                next,
                NewText {
                    title: &title,
                    content: &content,
                    second: second.as_ref(),
                    outdated: outdated.as_deref(),
                    creation_digest,
                },
                Some((optional_change.as_ref(), input.request_id.as_str())),
            )
            .await?,
        )
    };
    open_compliance_core::route_guard::record_writes::finish(
        &mut tx,
        &revision.policy_id,
        revision.revision,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
}

/// Refuses a save based on a draft that was saved in place since it was read.
fn require_read_edits(read: Option<i32>, current: &PolicyRevision) -> Result<(), AppError> {
    if read.is_some_and(|edits| edits != current.draft_edits) {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    Ok(())
}

fn normalize(title: &str, content: &str) -> Result<(String, String), AppError> {
    let title = text(title, TITLE_MAX).in_field("title")?;
    let content = content.replace("\r\n", "\n");
    if title.chars().any(char::is_control) {
        return Err(invalid_field("title"));
    }
    if content.trim().is_empty()
        || content.chars().count() > CONTENT_MAX
        || content.chars().any(|ch| !allowed_content_char(ch))
    {
        return Err(invalid_field("content"));
    }
    Ok((title, content))
}

fn change(class: PolicyChangeClass, reason: Option<&str>) -> Result<PolicyChange, AppError> {
    let reason = reason
        .map(|reason| text(reason, limits::TEXT_MAX))
        .transpose()
        .in_field("changeReason")?;
    if class == PolicyChangeClass::Minor && reason.is_none() {
        return Err(missing_field("changeReason"));
    }
    Ok(PolicyChange { class, reason })
}

fn bind_session(member: &Member, workspace: &str, actor: &str) -> Result<(), AppError> {
    if member.workspace_id != workspace {
        return Err(not_found());
    }
    if member.member_id != actor {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

fn bind_actor(
    member: &Member,
    workspace: &str,
    actor: &str,
    request_id: &str,
) -> Result<(), AppError> {
    bind_session(member, workspace, actor)?;
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

async fn require_policy(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    write: bool,
) -> Result<(), AppError> {
    let retired = policy_retired(connection, member, id, write).await?;
    if write && retired {
        return Err(errors::conflict(ErrorCode::PolicyRetired));
    }
    Ok(())
}

/// Locks the policy row (for update when `write`) and says whether the policy is retired.
async fn policy_retired(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    write: bool,
) -> Result<bool, AppError> {
    let lock = if write { "FOR UPDATE" } else { "FOR SHARE" };
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT retired_at IS NOT NULL FROM program_policies WHERE workspace_id=$1 AND id=$2 {lock}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

async fn require_current(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    expected: i32,
) -> Result<(), AppError> {
    let current = sqlx::query_scalar::<_, i32>(
        "SELECT revision FROM program_policy_revisions WHERE workspace_id=$1 AND policy_id=$2 ORDER BY revision DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if current != expected {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    Ok(())
}

fn creation_policy_digest(
    title: &str,
    content: &str,
    second: Option<&SecondText>,
) -> Result<[u8; 32], AppError> {
    let mut request = serde_json::json!({
        "title": title,
        "content": content,
    });
    if let Some(second) = second {
        request["secondText"] = serde_json::json!(second);
    }
    let bytes = serde_json::to_vec(&request).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(b"create_policy");
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

fn creation_revision_digest(
    policy_id: i64,
    expected_revision: i32,
    title: &str,
    content: &str,
    change: Option<&PolicyChange>,
    second: &SecondTextChange,
) -> Result<[u8; 32], AppError> {
    let mut request = serde_json::json!({
        "policyId": policy_id,
        "expectedRevision": expected_revision,
        "title": title,
        "content": content,
        "change": change,
    });
    second.fingerprint(&mut request);
    let bytes = serde_json::to_vec(&request).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(b"create_policy_revision");
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

fn in_place_edit_digest(
    policy_id: i64,
    expected_revision: i32,
    title: &str,
    content: &str,
    change: Option<&PolicyChange>,
    second: &SecondTextChange,
) -> Result<[u8; 32], AppError> {
    let mut request = serde_json::json!({
        "policyId": policy_id,
        "expectedRevision": expected_revision,
        "title": title,
        "content": content,
        "change": change,
    });
    second.fingerprint(&mut request);
    let bytes = serde_json::to_vec(&request).map_err(|_| invalid())?;
    let mut hasher = Sha256::new();
    hasher.update(b"edit_policy_draft_in_place");
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

/// The text of a new revision.
struct NewText<'a> {
    title: &'a str,
    content: &'a str,
    second: Option<&'a SecondText>,
    outdated: Option<&'a str>,
    /// The fingerprint of the request, kept when its saved text alone cannot answer a retry.
    creation_digest: Option<[u8; 32]>,
}

async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
    text: NewText<'_>,
    successor: Option<(Option<&PolicyChange>, &str)>,
) -> Result<PolicyRevision, AppError> {
    let change = successor.and_then(|(change, _)| change);
    let request_id = successor.map(|(_, request_id)| request_id);
    sqlx::query(
        "INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id,request_id,change_class,change_reason,
              text_language,second_language,second_title,second_content,prevailing_language,outdated_language,creation_digest)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(text.title)
    .bind(text.content)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(change.map(|change| change.class.as_str()))
    .bind(change.and_then(|change| change.reason.as_deref()))
    .bind(text.second.map(|second| second.first_language.as_str()))
    .bind(text.second.map(|second| second.language.as_str()))
    .bind(text.second.map(|second| second.title.as_str()))
    .bind(text.second.map(|second| second.content.as_str()))
    .bind(text.second.map(|second| second.prevailing_language.as_str()))
    .bind(text.outdated)
    .bind(text.creation_digest.as_ref().map(<[u8; 32]>::as_slice))
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    record_event(connection, member, id, number, "policy_revision_recorded").await?;
    revision(connection, member, id, number).await
}

async fn summary(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<PolicySummary, AppError> {
    let mut summary: PolicySummary = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SUMMARY_SELECT} AND policy.id=$2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    annotate_templates(std::slice::from_mut(&mut summary))?;
    Ok(summary)
}

/// Names each policy's starter template and the version this release ships of it.
fn annotate_templates(policies: &mut [PolicySummary]) -> Result<(), AppError> {
    for origin in policies
        .iter_mut()
        .filter_map(|policy| policy.template.as_mut())
    {
        origin.annotate()?;
    }
    Ok(())
}

#[derive(FromRow)]
struct PolicyRevisionWithCreationDigest {
    #[sqlx(flatten)]
    revision: PolicyRevision,
    creation_digest: Option<Vec<u8>>,
}

async fn revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
) -> Result<PolicyRevision, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} AND draft.revision=$3",
        revision_select_body()
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

async fn revision_with_creation_digest(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    number: i32,
) -> Result<(PolicyRevision, Option<Vec<u8>>), AppError> {
    let row: PolicyRevisionWithCreationDigest = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT draft.creation_digest,{} AND draft.revision=$3",
        revision_select_body()
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(number)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok((row.revision, row.creation_digest))
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    kind: &str,
) -> Result<(), AppError> {
    record_event_for_actor(
        connection,
        &member.workspace_id,
        &member.member_id,
        id,
        revision,
        kind,
    )
    .await
}

pub(crate) async fn record_event_for_actor(
    connection: &mut PgConnection,
    workspace_id: &str,
    actor_member_id: &str,
    id: i64,
    revision: i32,
    kind: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,policy_id,policy_revision) VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(workspace_id)
    .bind(actor_member_id)
    .bind(kind)
    .bind(id)
    .bind(revision)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

pub(crate) async fn record_optional_policy_event(
    connection: &mut PgConnection,
    member: &Member,
    policy_id: Option<i64>,
    kind: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,policy_id) VALUES ($1,$2,$3,$4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(policy_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

fn revision_number(value: &str) -> Result<i32, AppError> {
    i32::try_from(positive_id(value)?).map_err(|_| invalid())
}

/// Rejects BCE or extreme dates outside the safe 4-digit calendar year range (`1..=9999`),
/// preventing PostgreSQL `22008 datetime_field_overflow` errors from escaping as HTTP 500.
pub(crate) fn validate_calendar_date(date: NaiveDate) -> Result<NaiveDate, AppError> {
    if !(1..=9999).contains(&date.year()) {
        return Err(invalid());
    }
    Ok(date)
}

type PolicyPhaseCallback =
    for<'a> fn(
        &'a mut PgConnection,
        &'a str,
        i64,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>>;

/// Recompute the current phase of engagements with a dynamic policy selection.
#[derive(Clone, Copy)]
pub struct PolicyAuditPhases(pub PolicyPhaseCallback);
