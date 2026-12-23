//! The records Activity's Record filter offers: one register at a time, searched by the server and
//! answered a bounded number at a time, so the filter reaches every record however many the
//! workspace has, including the ones a register hides by default (retired scope entries, incident
//! exercises).

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    ApiError, AppError, AppState,
    access::{self, Member, RiskReadScope},
    capabilities::Capability,
    errors::{self, invalid},
    limits::TITLE_MAX,
    route_guard::{
        ADMINISTER, ADMINISTER_OR_MANAGE_PROGRAM, ANY_INTERNAL_MEMBER, ASSIGNED_WORK, Admits,
        MANAGE_PROGRAM, OWN_CONTROLS, READ_CHECKS_OR_APPROVE, READ_DATA_SUBJECT_REQUESTS,
        READ_POLICIES, READ_TESTS, READ_VENDORS, wrong_role_error,
    },
    validation::optional_text,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::{IntoParams, ToSchema};

use super::filters::{ActivityRecordType, RecordIdFilter, parse_record_id};
use crate::{checks, test_title_search};

/// The most records one answer offers; an answer that left matches out says so.
pub const RECORD_LIMIT: usize = 50;

/// Query parameters accepted by `GET /api/workspace/activity/records`.
#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ActivityRecordQuery {
    /// The register to search.
    #[param(inline)]
    pub record_type: ActivityRecordType,
    /// Words the record's title or identifying detail contains, in any order, or the record's exact
    /// ID, ignoring case; at most 160 characters. Cannot be combined with `recordId`.
    pub search: Option<String>,
    /// Interface language code, for example tr. With it, a search for a test or a check also matches a
    /// built-in test's title as that language shows it.
    pub language: Option<String>,
    /// Answers this one record, to name a record that is already selected.
    pub record_id: Option<String>,
}

/// What sets a record apart from the current ones of its register.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ActivityRecordState {
    /// A policy or scope entry that is no longer in use.
    Retired,
    /// An incident recorded as an exercise.
    Exercise,
    /// An API token that was revoked.
    Revoked,
    /// A member who no longer belongs to the workspace.
    Removed,
    /// A check whose evidence was deleted under a retention rule.
    Deleted,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ActivityRecord {
    id: String,
    /// The record's current title; for a member the display name, empty when none is recorded.
    title: String,
    /// What tells the record apart from others of the same title: a check's repository, an
    /// incident's reference, a vulnerability's scanner key or a member's contact email.
    #[schema(required = true)]
    detail: Option<String>,
    /// When a check ran, or when another record was created. Null for members and tests.
    #[schema(required = true)]
    recorded_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    state: Option<ActivityRecordState>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ActivityRecordPage {
    access: Member,
    records: Vec<ActivityRecord>,
    /// Whether more records match than the answer lists.
    has_more: bool,
}

/// What the register of `record_type` requires of its readers, so the filter never names a record
/// its reader could not find there. `None` for a type whose records are not picked one by one.
fn register(record_type: ActivityRecordType) -> Option<Admits> {
    match record_type {
        ActivityRecordType::Control | ActivityRecordType::Document => Some(OWN_CONTROLS),
        ActivityRecordType::Policy => Some(READ_POLICIES),
        ActivityRecordType::Check => Some(READ_CHECKS_OR_APPROVE),
        ActivityRecordType::Engagement
        | ActivityRecordType::Finding
        | ActivityRecordType::Statement
        | ActivityRecordType::ScopeEntry
        | ActivityRecordType::Incident
        | ActivityRecordType::Vulnerability
        | ActivityRecordType::InternalAudit
        | ActivityRecordType::ManagementReview => Some(MANAGE_PROGRAM),
        ActivityRecordType::Risk => Some(ANY_INTERNAL_MEMBER),
        ActivityRecordType::Vendor => Some(READ_VENDORS),
        ActivityRecordType::Dsr => Some(READ_DATA_SUBJECT_REQUESTS),
        ActivityRecordType::Nonconformity => Some(ASSIGNED_WORK),
        ActivityRecordType::ApiToken | ActivityRecordType::Member => Some(ADMINISTER),
        ActivityRecordType::CustomRule => Some(ADMINISTER_OR_MANAGE_PROGRAM),
        ActivityRecordType::Test => Some(READ_TESTS),
        ActivityRecordType::Change
        | ActivityRecordType::Processing
        | ActivityRecordType::TrustCenter
        | ActivityRecordType::Connector
        | ActivityRecordType::RestoreDrill => None,
    }
}

/// Which rows of a register its reader sees.
#[derive(Default)]
struct Reach<'a> {
    /// The member whose own records these are; `None` for every record of the workspace.
    owner: Option<&'a str>,
    /// Whether an owner also reads the risks with an acceptance proposal.
    with_acceptances: bool,
}

/// The rows of `record_type` this member reads in its register; `None` when they read none.
fn reach(record_type: ActivityRecordType, member: &Member) -> Result<Option<Reach<'_>>, AppError> {
    Ok(match record_type {
        ActivityRecordType::Check => checks::scope(Some(member)).map(|(_, owner)| Reach {
            owner,
            with_acceptances: false,
        }),
        ActivityRecordType::Risk => Some(match member.risk_read_scope()? {
            RiskReadScope::Workspace => Reach::default(),
            RiskReadScope::OwnedOrAcceptance(owner) => Reach {
                owner: Some(owner),
                with_acceptances: true,
            },
            RiskReadScope::Owned(owner) => Reach {
                owner: Some(owner),
                with_acceptances: false,
            },
        }),
        ActivityRecordType::Nonconformity => Some(Reach {
            owner: member
                .reach(Capability::ProgramManagement)
                .is_none()
                .then_some(member.member_id.as_str()),
            with_acceptances: false,
        }),
        _ => Some(Reach::default()),
    })
}

/// One register's rows as `id`, `title`, `detail`, `recorded_at`, `state` and `search_text`, ending
/// in its `WHERE` clause. `$1` is the workspace, `$2` the owner the reader is limited to and `$3`
/// whether that owner also reads risks with an acceptance proposal. `None` for a type the database
/// holds no register of.
fn source(record_type: ActivityRecordType) -> Option<String> {
    let revised = |table: &str, revisions: &str, key: &str, title: &str| {
        format!(
            "SELECT record.id::text AS id, head.title, NULL::text AS detail,
                    record.created_at AS recorded_at, NULL::text AS state,
                    head.title AS search_text
             FROM {table} record
             JOIN LATERAL (
                 SELECT revision.{title} AS title FROM {revisions} revision
                 WHERE (revision.workspace_id, revision.{key}) = (record.workspace_id, record.id)
                 ORDER BY revision.revision DESC LIMIT 1
             ) head ON TRUE
             WHERE record.workspace_id = $1"
        )
    };
    let titled = |table: &str, title: &str| {
        format!(
            "SELECT record.id::text AS id, record.{title} AS title, NULL::text AS detail,
                    record.created_at AS recorded_at, NULL::text AS state,
                    record.{title} AS search_text
             FROM {table} record WHERE record.workspace_id = $1"
        )
    };
    Some(match record_type {
        // A control keeps its first definition in its own row until it is revised.
        ActivityRecordType::Control => "SELECT record.id::text AS id, named.title,
                    NULL::text AS detail, record.created_at AS recorded_at, NULL::text AS state,
                    named.title AS search_text
             FROM program_controls record
             LEFT JOIN LATERAL (
                 SELECT revision.definition->>'title' AS title
                 FROM program_control_revisions revision
                 WHERE (revision.workspace_id, revision.control_id)
                     = (record.workspace_id, record.id)
                 ORDER BY revision.revision DESC LIMIT 1
             ) head ON TRUE
             CROSS JOIN LATERAL (SELECT COALESCE(head.title, record.title) AS title) named
             WHERE record.workspace_id = $1"
            .to_owned(),
        ActivityRecordType::Policy => "SELECT record.id::text AS id, head.title,
                    NULL::text AS detail, record.created_at AS recorded_at,
                    CASE WHEN record.retired_at IS NOT NULL THEN 'retired' END AS state,
                    head.title AS search_text
             FROM program_policies record
             JOIN LATERAL (
                 SELECT revision.title FROM program_policy_revisions revision
                 WHERE (revision.workspace_id, revision.policy_id)
                     = (record.workspace_id, record.id)
                 ORDER BY revision.revision DESC LIMIT 1
             ) head ON TRUE
             WHERE record.workspace_id = $1"
            .to_owned(),
        ActivityRecordType::Document => titled("evidence_documents", "title"),
        // A check is searched by its day too: a scheduled check records the same title and
        // repository every time it runs.
        ActivityRecordType::Check => format!(
            "SELECT checks.id, checks.title,
                    CASE WHEN checks.tombstoned_at IS NULL THEN checks.repository END AS detail,
                    checks.checked_at AS recorded_at,
                    CASE WHEN checks.tombstoned_at IS NOT NULL THEN 'deleted' END AS state,
                    concat_ws(' ', checks.title, checks.id,
                              CASE WHEN checks.tombstoned_at IS NULL THEN checks.repository END,
                              to_char(checks.checked_at AT TIME ZONE 'UTC',
                                      'YYYY-MM-DD FMDD Mon YYYY')) AS search_text
             FROM checks
             WHERE checks.workspace_id = $1
               AND (({check_scope}) OR ($2::text IS NULL AND checks.tombstoned_at IS NOT NULL))",
            check_scope = checks::check_scope(),
        ),
        ActivityRecordType::Engagement => titled("audit_engagements", "title"),
        ActivityRecordType::Finding => titled("external_findings", "title"),
        ActivityRecordType::Statement => titled("program_applicability_statements", "title"),
        ActivityRecordType::ScopeEntry => "SELECT record.id::text AS id, record.name AS title,
                    NULL::text AS detail, record.created_at AS recorded_at,
                    CASE WHEN NOT program_scope_entry_in_scope(
                        record.workspace_id, record.id, program_scope_today(), 'infinity')
                    THEN 'retired' END AS state,
                    record.name AS search_text
             FROM program_scope_current_entries record
             WHERE record.workspace_id = $1"
            .to_owned(),
        ActivityRecordType::Risk => "SELECT record.id::text AS id, head.title,
                    NULL::text AS detail, record.created_at AS recorded_at, NULL::text AS state,
                    head.title AS search_text
             FROM program_risks record
             JOIN LATERAL (
                 SELECT revision.title, revision.owner_member_id
                 FROM program_risk_snapshots revision
                 WHERE (revision.workspace_id, revision.risk_id) = (record.workspace_id, record.id)
                 ORDER BY revision.revision DESC LIMIT 1
             ) head ON TRUE
             WHERE record.workspace_id = $1
               AND ($2::text IS NULL OR head.owner_member_id = $2
                    OR ($3::boolean AND EXISTS (
                        SELECT 1 FROM program_risk_acceptances acceptance
                        WHERE (acceptance.workspace_id, acceptance.risk_id)
                            = (record.workspace_id, record.id)
                    )))"
        .to_owned(),
        ActivityRecordType::Incident => "SELECT record.id::text AS id, record.title,
                    record.reference AS detail, record.created_at AS recorded_at,
                    CASE WHEN record.is_exercise THEN 'exercise' END AS state,
                    concat_ws(' ', record.title, record.reference) AS search_text
             FROM incidents record WHERE record.workspace_id = $1"
            .to_owned(),
        ActivityRecordType::Vulnerability => "SELECT record.id::text AS id, record.title,
                    record.external_key AS detail, record.created_at AS recorded_at,
                    NULL::text AS state,
                    concat_ws(' ', record.title, record.external_key) AS search_text
             FROM vulnerabilities record WHERE record.workspace_id = $1"
            .to_owned(),
        ActivityRecordType::Vendor => revised("vendors", "vendor_revisions", "vendor_id", "name"),
        ActivityRecordType::Dsr => titled("data_subject_requests", "requester_ref"),
        ActivityRecordType::InternalAudit => revised(
            "internal_audits",
            "internal_audit_revisions",
            "audit_id",
            "title",
        ),
        ActivityRecordType::ManagementReview => revised(
            "management_reviews",
            "management_review_revisions",
            "review_id",
            "title",
        ),
        ActivityRecordType::Nonconformity => "SELECT record.id::text AS id, head.title,
                    NULL::text AS detail, record.created_at AS recorded_at, NULL::text AS state,
                    head.title AS search_text
             FROM nonconformities record
             JOIN LATERAL (
                 SELECT revision.title, revision.owner_member_id
                 FROM nonconformity_revisions revision
                 WHERE (revision.workspace_id, revision.nonconformity_id)
                     = (record.workspace_id, record.id)
                 ORDER BY revision.revision DESC LIMIT 1
             ) head ON TRUE
             WHERE record.workspace_id = $1
               AND ($2::text IS NULL OR head.owner_member_id = $2)"
            .to_owned(),
        ActivityRecordType::ApiToken => "SELECT record.id::text AS id, record.name AS title,
                    NULL::text AS detail, record.created_at AS recorded_at,
                    CASE WHEN record.revoked_at IS NOT NULL THEN 'revoked' END AS state,
                    record.name AS search_text
             FROM api_tokens record WHERE record.workspace_id = $1"
            .to_owned(),
        ActivityRecordType::CustomRule => "SELECT record.id, record.title, NULL::text AS detail,
                    record.created_at AS recorded_at, NULL::text AS state,
                    concat_ws(' ', record.title, record.id) AS search_text
             FROM custom_rules record WHERE record.workspace_id = $1"
            .to_owned(),
        // A removed member keeps the profile their past activity is named by.
        ActivityRecordType::Member => "SELECT person.member_id AS id,
                    COALESCE(profile.display_name, '') AS title, profile.contact_email AS detail,
                    NULL::timestamptz AS recorded_at,
                    CASE WHEN belongs.member_id IS NULL THEN 'removed' END AS state,
                    concat_ws(' ', profile.display_name, profile.contact_email, person.member_id)
                        AS search_text
             FROM (
                 SELECT member_id FROM workspace_members WHERE workspace_id = $1
                 UNION
                 SELECT member_id FROM workspace_member_profiles WHERE workspace_id = $1
             ) person
             LEFT JOIN workspace_members belongs
               ON (belongs.workspace_id, belongs.member_id) = ($1, person.member_id)
             LEFT JOIN workspace_member_profiles profile
               ON (profile.workspace_id, profile.member_id) = ($1, person.member_id)
             WHERE TRUE"
            .to_owned(),
        ActivityRecordType::Test
        | ActivityRecordType::Change
        | ActivityRecordType::Processing
        | ActivityRecordType::TrustCenter
        | ActivityRecordType::Connector
        | ActivityRecordType::RestoreDrill => return None,
    })
}

/// The rows of a [`source`] the search `$5` names by ID, or whose text holds each of its words `$6`.
///
/// `$8` holds the built-in tests' titles the search finds in the reader's language, for checks only.
const MATCHING: &str = "WHERE lower(record.id) = lower($5)
    OR 0 < ALL (SELECT strpos(lower(record.search_text), lower(word)) FROM unnest($6::text[]) word)
    OR record.title ^@ ANY($8::text[])";

/// The one record `$4` of a [`source`], compared in the type of its key so the key's index finds it.
fn named(record_type: ActivityRecordType) -> &'static str {
    match record_type {
        ActivityRecordType::Check => "checks.id = $4::text",
        ActivityRecordType::Member => "person.member_id = $4::text",
        ActivityRecordType::Engagement
        | ActivityRecordType::Finding
        | ActivityRecordType::CustomRule => "record.id = $4::text",
        _ => "record.id = $4::text::bigint",
    }
}

/// The shipped tests that match, in the order the registers' records are offered. The catalogue
/// ships with the server, so no query reads it.
fn tests(
    search: Option<&str>,
    record_id: Option<&str>,
    shown_titles: &[String],
) -> Vec<ActivityRecord> {
    let words: Vec<String> = search
        .into_iter()
        .flat_map(str::split_whitespace)
        .map(str::to_lowercase)
        .collect();
    let mut seen = HashSet::new();
    let mut records: Vec<ActivityRecord> = crate::test_catalog::SHIPPED
        .iter()
        .filter(|entry| seen.insert(entry.rule.id))
        .filter(|entry| record_id.is_none_or(|id| id == entry.rule.id))
        .filter(|entry| {
            let text = format!("{} {}", entry.rule.title, entry.rule.id).to_lowercase();
            words.iter().all(|word| text.contains(word))
                || shown_titles.iter().any(|title| title == entry.rule.title)
        })
        .map(|entry| ActivityRecord {
            id: entry.rule.id.to_owned(),
            title: entry.rule.title.to_owned(),
            detail: None,
            recorded_at: None,
            state: None,
        })
        .collect();
    let wanted = search.unwrap_or_default().to_lowercase();
    records.sort_by_cached_key(|record| {
        let title = record.title.to_lowercase();
        (
            record.id.to_lowercase() != wanted,
            title != wanted,
            !title.starts_with(&wanted),
            title,
            record.id.clone(),
        )
    });
    records
}

#[utoipa::path(
    get, path = "/api/workspace/activity/records", operation_id = "listWorkspaceActivityRecords",
    params(ActivityRecordQuery),
    responses(
        (status = 200, description = "Up to 50 records of one type the Record filter of Activity can be set to, including retired records and incident exercises: the record whose exact ID is searched for, then checks newest first and every other type by title with the closest title matches first. A member is offered only the records that type's own register shows them.", body = ActivityRecordPage),
        (status = 400, description = "Missing, unknown or unpickable record type, invalid search or record ID, or both a search and a record ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed, for Activity or for the register of this record type", body = ApiError),
        (status = 404, description = "Activity unavailable in this scope", body = ApiError),
        (status = 500, description = "Records could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ActivityRecordQuery>, QueryRejection>,
) -> Result<Json<ActivityRecordPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let record_type = query.record_type;
    let admits = register(record_type).ok_or_else(invalid)?;
    if !admits.admits(&member) {
        return Err(wrong_role_error());
    }
    let search = optional_text(query.search.as_deref(), TITLE_MAX)?;
    let record_id = query
        .record_id
        .as_deref()
        .map(|raw| parse_record_id(record_type, raw))
        .transpose()?
        .map(|id| match id {
            RecordIdFilter::BigInt(id) => id.to_string(),
            RecordIdFilter::Text(id) => id,
        });
    if search.is_some() && record_id.is_some() {
        return Err(invalid());
    }

    let shown_titles = match record_type {
        ActivityRecordType::Check | ActivityRecordType::Test => {
            test_title_search::english_titles(search.as_deref(), query.language.as_deref())
        }
        _ => Vec::new(),
    };
    let mut records = match (source(record_type), reach(record_type, &member)?) {
        (None, _) => tests(search.as_deref(), record_id.as_deref(), &shown_titles),
        (Some(_), None) => Vec::new(),
        (Some(source), Some(reach)) => {
            let words: Vec<&str> = search
                .as_deref()
                .into_iter()
                .flat_map(str::split_whitespace)
                .collect();
            let one = if record_id.is_some() {
                format!("AND {}", named(record_type))
            } else {
                String::new()
            };
            let order = if record_type == ActivityRecordType::Check {
                "record.recorded_at DESC, record.id"
            } else {
                "NULLIF(lower(record.title), '') NULLS LAST, record.id"
            };
            // A record the search names exactly, by its ID or its title, is never pushed out by
            // others that contain the same words.
            let (matching, closest) = match (&search, record_type) {
                (None, _) => ("", ""),
                (Some(_), ActivityRecordType::Check) => {
                    (MATCHING, "(lower(record.id) = lower($5)) DESC,")
                }
                (Some(_), _) => (
                    MATCHING,
                    "(lower(record.id) = lower($5)) DESC,
                     (lower(record.title) = lower($5)) DESC NULLS LAST,
                     starts_with(lower(record.title), lower($5)) DESC NULLS LAST,",
                ),
            };
            sqlx::query_as::<_, ActivityRecord>(sqlx::AssertSqlSafe(format!(
                "SELECT record.id, record.title, record.detail, record.recorded_at, record.state
                 FROM ({source} {one}) record {matching}
                 ORDER BY {closest} {order} LIMIT $7"
            )))
            .bind(&member.workspace_id)
            .bind(reach.owner)
            .bind(reach.with_acceptances)
            .bind(record_id.as_deref())
            .bind(search.as_deref())
            .bind(words)
            .bind(RECORD_LIMIT as i64 + 1)
            .bind(&shown_titles)
            .fetch_all(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
        }
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    let has_more = records.len() > RECORD_LIMIT;
    records.truncate(RECORD_LIMIT);
    Ok(Json(ActivityRecordPage {
        access: member,
        records,
        has_more,
    }))
}
