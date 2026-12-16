//! Query parameters, validation, and parameterized SQL predicates for workspace activity listing
//! and filtered CSV/JSON exports.

use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Utc};
use open_compliance_audit::evidence_retention::SYSTEM_RETENTION_ACTOR;
use open_compliance_controls::custom_rules::valid_rule_id;
use open_compliance_core::{
    AppError, errors::invalid, limits::TITLE_MAX, people::profile_display_name_sql, valid_id,
    validation::positive_id,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder};
use utoipa::{IntoParams, ToSchema};

use super::labels::{EVENT_LABELS, EXCEPTION_REASON_LABELS, VIEWED_EVENT_KINDS, is_known_kind};

/// Whether read/"viewed" events are excluded (default), included, or shown exclusively.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityReadFilter {
    Exclude,
    Include,
    Only,
}

impl ActivityReadFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exclude => "exclude",
            Self::Include => "include",
            Self::Only => "only",
        }
    }
}

/// Output format for `/api/workspace/activity/export`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityExportFormat {
    Csv,
    Json,
}

impl ActivityExportFormat {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Csv => "text/csv; charset=utf-8",
            Self::Json => "application/json; charset=utf-8",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }
}

/// Record categories supported by the `recordType` activity filter.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityRecordType {
    Control,
    Policy,
    Document,
    Check,
    Engagement,
    Finding,
    Statement,
    ScopeEntry,
    Risk,
    Incident,
    Vulnerability,
    Vendor,
    Dsr,
    InternalAudit,
    ManagementReview,
    Nonconformity,
    Change,
    Processing,
    TrustCenter,
    ApiToken,
    CustomRule,
    Member,
    Connector,
    Test,
    RestoreDrill,
}

impl ActivityRecordType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "control" => Some(Self::Control),
            "policy" => Some(Self::Policy),
            "document" => Some(Self::Document),
            "check" => Some(Self::Check),
            "engagement" => Some(Self::Engagement),
            "finding" => Some(Self::Finding),
            "statement" => Some(Self::Statement),
            "scope_entry" => Some(Self::ScopeEntry),
            "risk" => Some(Self::Risk),
            "incident" => Some(Self::Incident),
            "vulnerability" => Some(Self::Vulnerability),
            "vendor" => Some(Self::Vendor),
            "dsr" => Some(Self::Dsr),
            "internal_audit" => Some(Self::InternalAudit),
            "management_review" => Some(Self::ManagementReview),
            "nonconformity" => Some(Self::Nonconformity),
            "change" => Some(Self::Change),
            "processing" => Some(Self::Processing),
            "trust_center" => Some(Self::TrustCenter),
            "api_token" => Some(Self::ApiToken),
            "custom_rule" => Some(Self::CustomRule),
            "member" => Some(Self::Member),
            "connector" => Some(Self::Connector),
            "test" => Some(Self::Test),
            "restore_drill" => Some(Self::RestoreDrill),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Policy => "policy",
            Self::Document => "document",
            Self::Check => "check",
            Self::Engagement => "engagement",
            Self::Finding => "finding",
            Self::Statement => "statement",
            Self::ScopeEntry => "scope_entry",
            Self::Risk => "risk",
            Self::Incident => "incident",
            Self::Vulnerability => "vulnerability",
            Self::Vendor => "vendor",
            Self::Dsr => "dsr",
            Self::InternalAudit => "internal_audit",
            Self::ManagementReview => "management_review",
            Self::Nonconformity => "nonconformity",
            Self::Change => "change",
            Self::Processing => "processing",
            Self::TrustCenter => "trust_center",
            Self::ApiToken => "api_token",
            Self::CustomRule => "custom_rule",
            Self::Member => "member",
            Self::Connector => "connector",
            Self::Test => "test",
            Self::RestoreDrill => "restore_drill",
        }
    }

    fn type_sql(self) -> &'static str {
        match self {
            Self::Control => "(a.control_id IS NOT NULL OR commented.record_kind = 'control')",
            Self::Policy => "(a.policy_id IS NOT NULL OR commented.record_kind = 'policy')",
            Self::Document => "(a.document_id IS NOT NULL OR a.kind = 'document_access_denied')",
            Self::Check => "a.check_id IS NOT NULL",
            Self::Engagement => "a.audit_engagement_id IS NOT NULL",
            Self::Finding => "a.external_finding_id IS NOT NULL",
            Self::Statement => "a.applicability_statement_id IS NOT NULL",
            Self::ScopeEntry => "a.scope_entry_id IS NOT NULL",
            Self::Risk => "(a.risk_id IS NOT NULL OR commented.record_kind = 'risk')",
            Self::Incident => "a.incident_id IS NOT NULL",
            Self::Vulnerability => {
                "(a.vulnerability_id IS NOT NULL OR a.kind IN ('vulnerability_policy_updated', 'vulnerability_imported'))"
            }
            Self::Vendor => {
                "(a.kind IN ('audit_vendor_read', 'audit_vendor_revisions_read', 'audit_vendor_comments_read') OR commented.record_kind = 'vendor')"
            }
            Self::Dsr => "(a.kind LIKE 'dsr_%' OR a.kind = 'audit_dsr_read')",
            Self::InternalAudit => {
                "(a.kind LIKE 'internal_audit_%' OR a.kind = 'audit_internal_audit_read')"
            }
            Self::ManagementReview => {
                "(a.kind LIKE 'management_review_%' OR a.kind = 'audit_management_review_read')"
            }
            Self::Nonconformity => {
                "(a.kind LIKE 'nonconformity_%' OR a.kind = 'audit_nonconformity_read')"
            }
            Self::Change => {
                "(a.kind LIKE 'change_record_%' OR a.kind = 'api_token_change_recorded')"
            }
            Self::Processing => {
                "(a.kind LIKE 'processing_%' OR a.kind LIKE 'audit_processing_export_%')"
            }
            Self::TrustCenter => "a.kind LIKE 'trust_center_%'",
            Self::ApiToken => "a.api_token_id IS NOT NULL",
            Self::CustomRule => "a.custom_rule_id IS NOT NULL",
            Self::Member => {
                "a.kind IN ('access_issued', 'access_revoked', 'member_added', 'member_role_changed', 'break_glass_sign_in', 'saml_settings_changed', 'signed_in', 'signed_out', 'oidc_identity_linked', 'example_role_switched', 'sign_in_throttled', 'oidc_policy_invalidated')"
            }
            Self::Connector => {
                "(a.github_repository_id IS NOT NULL OR a.kind LIKE 'connector_%' OR a.kind LIKE 'github_%' OR a.kind LIKE 'google_%' OR a.kind LIKE 'aws_%' OR a.kind LIKE 'azure_%' OR a.kind LIKE 'entra_%' OR a.kind LIKE 'okta_%' OR a.kind LIKE 'rippling_%' OR a.kind LIKE 'jumpcloud_%' OR a.kind LIKE 'supabase_%' OR a.kind LIKE 'vercel_%' OR a.kind LIKE 'cloudflare_%' OR a.kind LIKE 'netlify_%' OR a.kind LIKE 'heroku_%' OR a.kind LIKE 'render_%' OR a.kind LIKE 'digitalocean_%' OR a.kind LIKE 'mongodb_atlas_%' OR a.kind LIKE 'intune_%' OR a.kind LIKE 'jamf_pro_%' OR a.kind LIKE 'kandji_%' OR a.kind LIKE 'bitbucket_%' OR a.kind LIKE 'gitlab_%' OR a.kind LIKE 'email_domain_%' OR a.kind LIKE 'prowler_%' OR a.kind LIKE 'crowdstrike_falcon_%' OR a.kind LIKE 'microsoft_defender_endpoint_%' OR a.kind LIKE 'datadog_%' OR a.kind LIKE 'knowbe4_%' OR a.kind LIKE 'onepassword_%' OR a.kind LIKE 'pagerduty_%' OR a.kind LIKE 'bamboohr_%' OR a.kind LIKE 'deel_%' OR a.kind LIKE 'jira_%' OR a.kind LIKE 'linear_%' OR a.kind LIKE 'snyk_%' OR a.kind LIKE 'sophos_central_%' OR a.kind LIKE 'snowflake_%' OR a.kind LIKE 'people_joins_%' OR a.kind LIKE 'tenable_vm_%' OR a.kind LIKE 'qualys_vmdr_%' OR a.kind LIKE 'fleet_%')"
            }
            Self::Test => "(a.test_rule_id IS NOT NULL OR commented.record_kind = 'test')",
            Self::RestoreDrill => "a.restore_drill_id IS NOT NULL",
        }
    }
}

/// Query parameters accepted by `GET /api/workspace/activity`.
#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ActivityQuery {
    /// Use nextBefore from the preceding page.
    pub before: Option<String>,
    /// Comma-separated actor member IDs (matches the actor who performed the event).
    pub actor: Option<String>,
    /// Comma-separated record types (e.g. `control`, `policy`, `document`, `engagement`).
    pub record_type: Option<String>,
    /// Specific record ID when a single `recordType` is selected.
    pub record_id: Option<String>,
    /// Comma-separated event kinds (e.g. `control_revised,sign_in_throttled`).
    pub kind: Option<String>,
    /// Comma-separated event kinds to leave out (e.g. `signed_in`), for a list that should not show routine events.
    pub exclude_kind: Option<String>,
    /// Inclusive UTC start date (`YYYY-MM-DD`).
    pub from: Option<String>,
    /// Inclusive UTC end date (`YYYY-MM-DD`).
    pub to: Option<String>,
    /// Read/"viewed" event filter: `exclude` (default), `include`, or `only`.
    #[param(inline)]
    pub reads: Option<ActivityReadFilter>,
    /// Case-insensitive text search across record titles, IDs, details, and actor names.
    pub q: Option<String>,
}

/// Query parameters accepted by `GET /api/workspace/activity/export`.
#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ActivityExportQuery {
    /// Export format: `csv` or `json`.
    #[param(inline)]
    pub format: ActivityExportFormat,
    /// Comma-separated actor member IDs.
    pub actor: Option<String>,
    /// Comma-separated record types.
    pub record_type: Option<String>,
    /// Specific record ID when a single `recordType` is selected.
    pub record_id: Option<String>,
    /// Comma-separated event kinds.
    pub kind: Option<String>,
    /// Inclusive UTC start date (`YYYY-MM-DD`).
    pub from: Option<String>,
    /// Inclusive UTC end date (`YYYY-MM-DD`).
    pub to: Option<String>,
    /// Read/"viewed" event filter: `exclude` (default), `include`, or `only`.
    #[param(inline)]
    pub reads: Option<ActivityReadFilter>,
    /// Case-insensitive text search.
    pub q: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordIdFilter {
    BigInt(i64),
    Text(String),
}

/// Validated, normalized filter state shared by listing and exporting.
#[derive(Clone, Debug)]
pub struct ParsedActivityFilters {
    pub actors: Vec<String>,
    pub record_types: Vec<ActivityRecordType>,
    pub record_id: Option<(ActivityRecordType, RecordIdFilter)>,
    pub kinds: Vec<String>,
    pub excluded_kinds: Vec<String>,
    pub from_date: Option<NaiveDate>,
    pub from_start: Option<DateTime<Utc>>,
    pub to_date: Option<NaiveDate>,
    pub to_exclusive_end: Option<DateTime<Utc>>,
    pub reads: Option<ActivityReadFilter>,
    pub search: Option<String>,
}

/// Raw query parameters fed into [`ParsedActivityFilters::parse`].
#[derive(Clone, Copy, Debug, Default)]
pub struct RawActivityFilterParams<'a> {
    pub actor: Option<&'a str>,
    pub record_type: Option<&'a str>,
    pub record_id: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub exclude_kind: Option<&'a str>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub reads: Option<ActivityReadFilter>,
    pub q: Option<&'a str>,
}

impl ParsedActivityFilters {
    pub fn parse(raw: RawActivityFilterParams<'_>) -> Result<Self, AppError> {
        let RawActivityFilterParams {
            actor,
            record_type,
            record_id,
            kind,
            exclude_kind,
            from,
            to,
            reads,
            q,
        } = raw;
        let actors = parse_csv_tokens(actor, |token| {
            if is_valid_activity_actor(token) {
                Ok(token.to_owned())
            } else {
                Err(invalid())
            }
        })?;
        let record_types = parse_csv_tokens(record_type, |token| {
            ActivityRecordType::parse(token).ok_or_else(invalid)
        })?;
        let kinds = parse_csv_tokens(kind, |token| {
            if is_known_kind(token) {
                Ok(token.to_owned())
            } else {
                Err(invalid())
            }
        })?;

        let excluded_kinds = parse_csv_tokens(exclude_kind, |token| {
            if is_known_kind(token) {
                Ok(token.to_owned())
            } else {
                Err(invalid())
            }
        })?;

        let parsed_record_id = match record_id.map(str::trim).filter(|value| !value.is_empty()) {
            None => None,
            Some(raw_id) => {
                if record_types.len() != 1 {
                    return Err(invalid());
                }
                let kind_type = record_types[0];
                let parsed = parse_record_id(kind_type, raw_id)?;
                Some((kind_type, parsed))
            }
        };

        let from_date = from
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(parse_utc_day)
            .transpose()?;
        let to_date = to
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(parse_utc_day)
            .transpose()?;
        if let (Some(start), Some(end)) = (from_date, to_date)
            && start > end
        {
            return Err(invalid());
        }

        let from_start = from_date
            .map(|day| {
                let dt = day.and_hms_opt(0, 0, 0).ok_or_else(invalid)?;
                Ok::<_, AppError>(Utc.from_utc_datetime(&dt))
            })
            .transpose()?;
        let to_exclusive_end = to_date
            .map(|day| {
                let next = day.succ_opt().ok_or_else(invalid)?;
                let dt = next.and_hms_opt(0, 0, 0).ok_or_else(invalid)?;
                Ok::<_, AppError>(Utc.from_utc_datetime(&dt))
            })
            .transpose()?;

        let search = match q.map(str::trim).filter(|value| !value.is_empty()) {
            None => None,
            Some(raw) if raw.contains('\0') || raw.chars().count() > TITLE_MAX => {
                return Err(invalid());
            }
            Some(raw) => Some(raw.to_owned()),
        };

        Ok(Self {
            actors,
            record_types,
            record_id: parsed_record_id,
            kinds,
            excluded_kinds,
            from_date,
            from_start,
            to_date,
            to_exclusive_end,
            reads,
            search,
        })
    }

    /// Effective read filter applied to SQL queries:
    /// - explicit `reads` always wins;
    /// - when omitted and specific `kinds` are requested, do not exclude those kinds;
    /// - when omitted with no `kinds`, default to `Exclude`.
    pub fn effective_reads(&self) -> ActivityReadFilter {
        match self.reads {
            Some(mode) => mode,
            None if !self.kinds.is_empty() => ActivityReadFilter::Include,
            None => ActivityReadFilter::Exclude,
        }
    }

    /// Appends all active filter predicates to a `QueryBuilder` whose `WHERE` already binds
    /// `a.workspace_id`.
    pub fn push_where(&self, qb: &mut QueryBuilder<Postgres>) {
        match self.effective_reads() {
            ActivityReadFilter::Exclude => {
                qb.push(" AND NOT (a.kind = ANY(");
                qb.push_bind(VIEWED_EVENT_KINDS);
                qb.push("))");
                if self.kinds.is_empty() && !self.record_types.contains(&ActivityRecordType::Member)
                {
                    qb.push(" AND a.kind <> 'example_role_switched'");
                }
            }
            ActivityReadFilter::Only => {
                qb.push(" AND a.kind = ANY(");
                qb.push_bind(VIEWED_EVENT_KINDS);
                qb.push(")");
            }
            ActivityReadFilter::Include => {}
        }

        if !self.actors.is_empty() {
            qb.push(" AND COALESCE(a.actor_member_id, a.member_id) = ANY(");
            qb.push_bind(&self.actors);
            qb.push(")");
        }

        if !self.kinds.is_empty() {
            qb.push(" AND a.kind = ANY(");
            qb.push_bind(&self.kinds);
            qb.push(")");
        }

        if !self.excluded_kinds.is_empty() {
            qb.push(" AND NOT (a.kind = ANY(");
            qb.push_bind(&self.excluded_kinds);
            qb.push("))");
        }

        if !self.record_types.is_empty() {
            qb.push(" AND (");
            for (index, record_type) in self.record_types.iter().enumerate() {
                if index > 0 {
                    qb.push(" OR ");
                }
                qb.push(record_type.type_sql());
            }
            qb.push(")");
        }

        if let Some((record_type, id)) = &self.record_id {
            push_record_id_predicate(qb, *record_type, id);
        }

        if let Some(start) = self.from_start {
            qb.push(" AND a.occurred_at >= ");
            qb.push_bind(start);
        }
        if let Some(end) = self.to_exclusive_end {
            qb.push(" AND a.occurred_at < ");
            qb.push_bind(end);
        }

        if let Some(search) = &self.search {
            let search_lower = search.to_lowercase();
            let matching_label_kinds: Vec<String> = EVENT_LABELS
                .iter()
                .filter(|(_, label)| label.to_lowercase().contains(&search_lower))
                .map(|(kind, _)| (*kind).to_owned())
                .collect();
            let mut matching_test_rule_ids = Vec::new();
            let mut matching_test_settings = Vec::new();
            for entry in crate::test_catalog::SHIPPED {
                if entry.rule.title.to_lowercase().contains(&search_lower) {
                    matching_test_rule_ids.push(entry.rule.id.to_owned());
                }
                if let Some(rule) = crate::test_catalog::parameters(entry.rule.id) {
                    for parameter in rule.parameters {
                        if parameter.label.to_lowercase().contains(&search_lower) {
                            matching_test_settings
                                .push(format!("{}:{}", entry.rule.id, parameter.key));
                        }
                    }
                }
            }
            let matching_exception_reason_codes: Vec<String> = EXCEPTION_REASON_LABELS
                .iter()
                .filter(|(_, label)| label.to_lowercase().contains(&search_lower))
                .map(|(code, _)| (*code).to_owned())
                .collect();
            let matches_system = "system".contains(&search_lower);
            let matches_retention_scheduler = "retention scheduler".contains(&search_lower)
                || SYSTEM_RETENTION_ACTOR.contains(&search_lower);

            qb.push(" AND EXISTS (SELECT 1 FROM (SELECT ");
            qb.push_bind(search_lower);
            qb.push("::text AS q) search_term WHERE strpos(lower(a.kind), search_term.q) > 0");
            if !matching_label_kinds.is_empty() {
                qb.push(" OR a.kind = ANY(");
                qb.push_bind(matching_label_kinds);
                qb.push(")");
            }
            if !matching_test_rule_ids.is_empty() {
                qb.push(" OR a.test_rule_id = ANY(");
                qb.push_bind(matching_test_rule_ids);
                qb.push(")");
            }
            if !matching_test_settings.is_empty() {
                qb.push(" OR (a.test_rule_id || ':' || a.test_setting) = ANY(");
                qb.push_bind(matching_test_settings);
                qb.push(")");
            }
            if !matching_exception_reason_codes.is_empty() {
                qb.push(
                    " OR COALESCE(exception_proposal.reason_code, proposed_exception.reason_code, risk_acceptance.reason_code) = ANY(",
                );
                qb.push_bind(matching_exception_reason_codes);
                qb.push(")");
            }
            if matches_system {
                qb.push(" OR COALESCE(a.actor_member_id, a.member_id) = 'system'");
            }
            if matches_retention_scheduler {
                qb.push(" OR COALESCE(a.actor_member_id, a.member_id) = ");
                qb.push_bind(SYSTEM_RETENTION_ACTOR);
            }
            for &expr in SEARCH_TEXT_EXPRESSIONS {
                push_search_contains(qb, expr);
            }
            qb.push(concat!(
                " OR EXISTS (
                    SELECT 1 FROM workspace_member_profiles p
                    WHERE p.workspace_id = a.workspace_id
                      AND (
                          p.member_id IN (a.member_id, COALESCE(a.actor_member_id, a.member_id))
                          OR (a.kind IN ('audit_reviewer_invited', 'audit_reviewer_removed')
                              AND p.member_id = a.audit_item_id)
                      )
                      AND strpos(lower(",
                profile_display_name_sql!("p"),
                "), search_term.q) > 0))",
            ));
        }
    }
}

const SEARCH_TEXT_EXPRESSIONS: &[&str] = &[
    "a.id::text",
    "a.check_id",
    "a.external_finding_id",
    "a.audit_engagement_id",
    "a.audit_item_id",
    "a.control_id::text",
    "a.policy_id::text",
    "a.document_id::text",
    "a.applicability_statement_id::text",
    "a.scope_entry_id::text",
    "a.risk_id::text",
    "a.incident_id::text",
    "a.vulnerability_id::text",
    "a.custom_rule_id",
    "a.api_token_id::text",
    "a.restore_drill_id::text",
    "a.trust_center_document_id",
    "a.test_rule_id",
    "a.test_setting",
    "check_record.title",
    "finding.title",
    "CASE WHEN a.control_revision = 1 THEN control.title ELSE COALESCE(control_revision.title, control.title) END",
    "policy_revision.title",
    "COALESCE(tc_doc.public_title, document.title)",
    "statement.title",
    "scope_entry.name",
    "engagement.title",
    "resolved.audit_feedback_item_title",
    "custom_rule.title",
    "api_token.name",
    "incident.title",
    "vulnerability.title",
    "resolved.vendor_name",
    "resolved.risk_title",
    "commented_record.title",
    "resolved.dsr_ref",
    "resolved.internal_audit_title",
    "resolved.management_review_title",
    "resolved.nonconformity_title",
    "resolved.iso27001_soa_title",
    "resolved.risk_snapshot_title",
    "resolved.risk_treatment_item_title",
    "resolved.isms_objective_title",
    "resolved.github_repository_name",
    "due_request.prompt",
    "a.sign_in_throttle_source",
    "COALESCE(change.reason, assurance_change.reason)",
    "due_change.reason",
    "scope_correction.reason",
    "risk_lifecycle_event.reason",
    "COALESCE(exception_decision.reason, proposed_exception.reason)",
    "COALESCE(exception_proposal.reason_code, proposed_exception.reason_code, risk_acceptance.reason_code)",
    "COALESCE(google_account.primary_email, roster_decision.user_id)",
    "roster_decision.reason",
    "COALESCE(okta_account.login, okta_decision.user_id)",
    "okta_decision.user_id",
    "okta_decision.reason",
    "COALESCE(entra_account.display_name, entra_account.user_principal_name, entra_decision.object_id)",
    "entra_account.user_principal_name",
    "entra_decision.object_id",
    "entra_decision.reason",
    "restore_drill.notes",
];

fn push_search_contains(qb: &mut QueryBuilder<Postgres>, expr: &str) {
    qb.push(" OR strpos(lower(");
    qb.push(expr);
    qb.push("), search_term.q) > 0");
}

/// Closes a record ID predicate opened with ` AND (<column> = <id>`, also matching the comment
/// events on the record of `kind` whose ID is `id`.
fn push_commented_record(qb: &mut QueryBuilder<Postgres>, kind: &'static str, id: String) {
    qb.push(" OR (commented.record_kind = '");
    qb.push(kind);
    qb.push("' AND commented.record_id = ");
    qb.push_bind(id);
    qb.push("))");
}

fn push_record_id_predicate(
    qb: &mut QueryBuilder<Postgres>,
    record_type: ActivityRecordType,
    id: &RecordIdFilter,
) {
    match (record_type, id) {
        (ActivityRecordType::Control, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND (a.control_id = ");
            qb.push_bind(*v);
            push_commented_record(qb, "control", v.to_string());
        }
        (ActivityRecordType::Policy, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND (a.policy_id = ");
            qb.push_bind(*v);
            push_commented_record(qb, "policy", v.to_string());
        }
        (ActivityRecordType::Document, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND a.document_id = ");
            qb.push_bind(*v);
        }
        (ActivityRecordType::Statement, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND a.applicability_statement_id = ");
            qb.push_bind(*v);
        }
        (ActivityRecordType::ScopeEntry, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND a.scope_entry_id = ");
            qb.push_bind(*v);
        }
        (ActivityRecordType::Risk, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND (a.risk_id = ");
            qb.push_bind(*v);
            push_commented_record(qb, "risk", v.to_string());
        }
        (ActivityRecordType::Incident, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND a.incident_id = ");
            qb.push_bind(*v);
        }
        (ActivityRecordType::Vulnerability, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND a.vulnerability_id = ");
            qb.push_bind(*v);
        }
        (ActivityRecordType::ApiToken, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND a.api_token_id = ");
            qb.push_bind(*v);
        }
        (ActivityRecordType::CustomRule, RecordIdFilter::Text(v)) => {
            qb.push(" AND a.custom_rule_id = ");
            qb.push_bind(v);
        }
        (ActivityRecordType::RestoreDrill, RecordIdFilter::BigInt(v)) => {
            qb.push(" AND a.restore_drill_id = ");
            qb.push_bind(*v);
        }
        (ActivityRecordType::Check, RecordIdFilter::Text(v)) => {
            qb.push(" AND a.check_id = ");
            qb.push_bind(v);
        }
        (ActivityRecordType::Engagement, RecordIdFilter::Text(v)) => {
            qb.push(" AND a.audit_engagement_id = ");
            qb.push_bind(v);
        }
        (ActivityRecordType::Finding, RecordIdFilter::Text(v)) => {
            qb.push(" AND a.external_finding_id = ");
            qb.push_bind(v);
        }
        (ActivityRecordType::Vendor, RecordIdFilter::Text(v)) => {
            qb.push(" AND (a.audit_item_id = ");
            qb.push_bind(v);
            push_commented_record(qb, "vendor", v.clone());
        }
        (
            ActivityRecordType::Dsr
            | ActivityRecordType::InternalAudit
            | ActivityRecordType::ManagementReview
            | ActivityRecordType::Nonconformity,
            RecordIdFilter::Text(v),
        ) => {
            qb.push(" AND a.audit_item_id = ");
            qb.push_bind(v);
        }
        (ActivityRecordType::TrustCenter, RecordIdFilter::Text(v)) => {
            qb.push(" AND (a.trust_center_document_id = ");
            qb.push_bind(v);
            qb.push(" OR a.document_id::text = ");
            qb.push_bind(v);
            qb.push(")");
        }
        (ActivityRecordType::Member, RecordIdFilter::Text(v)) => {
            qb.push(" AND (a.member_id = ");
            qb.push_bind(v);
            qb.push(" OR a.actor_member_id = ");
            qb.push_bind(v);
            qb.push(")");
        }
        (ActivityRecordType::Test, RecordIdFilter::Text(v)) => {
            qb.push(" AND (a.test_rule_id = ");
            qb.push_bind(v);
            push_commented_record(qb, "test", v.clone());
        }
        _ => {
            qb.push(" AND FALSE");
        }
    }
}

fn parse_record_id(record_type: ActivityRecordType, raw: &str) -> Result<RecordIdFilter, AppError> {
    match record_type {
        ActivityRecordType::Control
        | ActivityRecordType::Policy
        | ActivityRecordType::Document
        | ActivityRecordType::Statement
        | ActivityRecordType::ScopeEntry
        | ActivityRecordType::Risk
        | ActivityRecordType::Incident
        | ActivityRecordType::Vulnerability
        | ActivityRecordType::ApiToken
        | ActivityRecordType::RestoreDrill => Ok(RecordIdFilter::BigInt(positive_id(raw)?)),
        ActivityRecordType::CustomRule => {
            if !valid_rule_id(raw) {
                return Err(invalid());
            }
            Ok(RecordIdFilter::Text(raw.to_owned()))
        }
        ActivityRecordType::Vendor
        | ActivityRecordType::Dsr
        | ActivityRecordType::InternalAudit
        | ActivityRecordType::ManagementReview
        | ActivityRecordType::Nonconformity => {
            let parsed = positive_id(raw)?;
            Ok(RecordIdFilter::Text(parsed.to_string()))
        }
        ActivityRecordType::Member => {
            if !valid_id(raw) {
                return Err(invalid());
            }
            Ok(RecordIdFilter::Text(raw.to_owned()))
        }
        ActivityRecordType::Check
        | ActivityRecordType::Engagement
        | ActivityRecordType::Finding
        | ActivityRecordType::TrustCenter
        | ActivityRecordType::Test => {
            if raw.is_empty()
                || matches!(raw, "." | "..")
                || raw.len() > 256
                || !raw
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            {
                return Err(invalid());
            }
            Ok(RecordIdFilter::Text(raw.to_owned()))
        }
        ActivityRecordType::Change
        | ActivityRecordType::Processing
        | ActivityRecordType::Connector => Err(invalid()),
    }
}

fn is_valid_activity_actor(token: &str) -> bool {
    valid_id(token) || token == SYSTEM_RETENTION_ACTOR
}

fn parse_csv_tokens<T: Ord>(
    raw: Option<&str>,
    parse: impl Fn(&str) -> Result<T, AppError>,
) -> Result<Vec<T>, AppError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut values = Vec::new();
    for token in trimmed.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err(invalid());
        }
        values.push(parse(token)?);
    }
    values.sort();
    values.dedup();
    Ok(values)
}

fn parse_utc_day(raw: &str) -> Result<NaiveDate, AppError> {
    if raw.len() != 10 {
        return Err(invalid());
    }
    let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| invalid())?;
    if !(1..=9998).contains(&date.year()) {
        return Err(invalid());
    }
    Ok(date)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_reads_excludes_views_unless_explicit_kinds_are_requested() {
        let default = ParsedActivityFilters::parse(RawActivityFilterParams::default())
            .expect("empty filters");
        assert_eq!(default.effective_reads(), ActivityReadFilter::Exclude);

        let with_kind = ParsedActivityFilters::parse(RawActivityFilterParams {
            kind: Some("audit_vendor_read"),
            ..Default::default()
        })
        .expect("explicit read kind");
        assert_eq!(with_kind.effective_reads(), ActivityReadFilter::Include);

        let explicit_exclude = ParsedActivityFilters::parse(RawActivityFilterParams {
            kind: Some("audit_vendor_read"),
            reads: Some(ActivityReadFilter::Exclude),
            ..Default::default()
        })
        .expect("explicit exclude");
        assert_eq!(
            explicit_exclude.effective_reads(),
            ActivityReadFilter::Exclude
        );
    }

    #[test]
    fn rejects_invalid_filters_and_inverted_date_ranges() {
        assert!(
            ParsedActivityFilters::parse(RawActivityFilterParams {
                record_id: Some("12"),
                ..Default::default()
            })
            .is_err(),
            "recordId without recordType must be rejected"
        );
        assert!(
            ParsedActivityFilters::parse(RawActivityFilterParams {
                record_type: Some("control,policy"),
                record_id: Some("12"),
                ..Default::default()
            })
            .is_err(),
            "recordId with multiple recordTypes must be rejected"
        );
        assert!(
            ParsedActivityFilters::parse(RawActivityFilterParams {
                record_type: Some("control"),
                record_id: Some("not-a-number"),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ParsedActivityFilters::parse(RawActivityFilterParams {
                kind: Some("not_a_real_event_kind"),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ParsedActivityFilters::parse(RawActivityFilterParams {
                from: Some("2026-12-10"),
                to: Some("2026-12-09"),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ParsedActivityFilters::parse(RawActivityFilterParams {
                from: Some("2026-13-01"),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn accepts_throttling_oidc_and_trust_center_kinds() {
        let parsed = ParsedActivityFilters::parse(RawActivityFilterParams {
            actor: Some("system,priya"),
            record_type: Some("control"),
            record_id: Some("42"),
            kind: Some("sign_in_throttled,oidc_policy_invalidated,trust_center_document_published,trust_center_document_updated,trust_center_document_withdrawn,trust_center_settings_updated"),
            from: Some("2026-12-01"),
            to: Some("2026-12-31"),
            reads: Some(ActivityReadFilter::Include),
            q: Some("access"),
            ..Default::default()
        })
        .expect("valid filters");
        assert_eq!(parsed.actors, vec!["priya", "system"]);
        assert_eq!(parsed.kinds.len(), 6);
        assert_eq!(
            parsed.record_id,
            Some((ActivityRecordType::Control, RecordIdFilter::BigInt(42)))
        );
    }

    #[test]
    fn custom_rule_slugs_and_split_governance_types_parse_accurately() {
        for slug in ["backup.verified", "42", "a1.b2-c3"] {
            let parsed = ParsedActivityFilters::parse(RawActivityFilterParams {
                record_type: Some("custom_rule"),
                record_id: Some(slug),
                ..Default::default()
            })
            .expect("valid custom rule slug");
            assert_eq!(
                parsed.record_id,
                Some((
                    ActivityRecordType::CustomRule,
                    RecordIdFilter::Text(slug.to_owned()),
                ))
            );
        }
        for bad_slug in ["../bad", "UPPER", ".leading", "a..b"] {
            assert!(
                ParsedActivityFilters::parse(RawActivityFilterParams {
                    record_type: Some("custom_rule"),
                    record_id: Some(bad_slug),
                    ..Default::default()
                })
                .is_err(),
                "invalid custom rule slug {bad_slug} must be rejected"
            );
        }

        assert!(
            ParsedActivityFilters::parse(RawActivityFilterParams {
                record_type: Some("governance"),
                ..Default::default()
            })
            .is_err(),
            "legacy governance recordType must be rejected"
        );
        for (raw, expected) in [
            ("internal_audit", ActivityRecordType::InternalAudit),
            ("management_review", ActivityRecordType::ManagementReview),
            ("nonconformity", ActivityRecordType::Nonconformity),
        ] {
            let parsed = ParsedActivityFilters::parse(RawActivityFilterParams {
                record_type: Some(raw),
                record_id: Some("1"),
                ..Default::default()
            })
            .expect("split governance recordType");
            assert_eq!(
                parsed.record_id,
                Some((expected, RecordIdFilter::Text("1".to_owned())))
            );
        }
    }

    #[test]
    fn search_where_binds_lowered_text_once_and_reuses_lateral_lookups() {
        let parsed = ParsedActivityFilters::parse(RawActivityFilterParams {
            q: Some("UniqueNonLabelTerm"),
            ..Default::default()
        })
        .expect("valid search filter");
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("WHERE a.workspace_id = ");
        qb.push_bind("ws-1");
        parsed.push_where(&mut qb);
        let sql = qb.sql();
        let sql = sql.as_str();

        // $1 = workspace_id, $2 = VIEWED_EVENT_KINDS, $3 = search_lower (bound once).
        assert!(sql.contains("SELECT $3::text AS q) search_term"));
        assert!(!sql.contains("$4"), "search text must be bound once: {sql}");
        for column in [
            "resolved.vendor_name",
            "resolved.audit_feedback_item_title",
            "resolved.risk_title",
            "resolved.dsr_ref",
            "resolved.internal_audit_title",
            "resolved.management_review_title",
            "resolved.nonconformity_title",
            "resolved.github_repository_name",
        ] {
            assert!(
                sql.contains(column),
                "expected {column} in search WHERE clause"
            );
        }
        assert!(!sql.contains("github_repositories"));
        assert!(!sql.contains("program_risk_snapshots"));
    }

    #[test]
    fn default_changes_excludes_example_role_switched_until_member_all_or_kind_requested() {
        let sql_for = |params: RawActivityFilterParams<'_>| {
            let parsed = ParsedActivityFilters::parse(params).expect("valid filters");
            let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("WHERE a.workspace_id = ");
            qb.push_bind("ws-1");
            parsed.push_where(&mut qb);
            qb.sql().as_str().to_owned()
        };

        let default_sql = sql_for(RawActivityFilterParams::default());
        assert!(
            default_sql.contains("a.kind <> 'example_role_switched'"),
            "default Changes must exclude example_role_switched: {default_sql}"
        );

        let explicit_exclude_sql = sql_for(RawActivityFilterParams {
            reads: Some(ActivityReadFilter::Exclude),
            ..Default::default()
        });
        assert!(
            explicit_exclude_sql.contains("a.kind <> 'example_role_switched'"),
            "explicit reads=exclude must exclude example_role_switched: {explicit_exclude_sql}"
        );

        let member_sql = sql_for(RawActivityFilterParams {
            record_type: Some("member"),
            ..Default::default()
        });
        assert!(
            !member_sql.contains("a.kind <> 'example_role_switched'"),
            "recordType=member must keep example_role_switched: {member_sql}"
        );

        let include_sql = sql_for(RawActivityFilterParams {
            reads: Some(ActivityReadFilter::Include),
            ..Default::default()
        });
        assert!(
            !include_sql.contains("a.kind <> 'example_role_switched'"),
            "reads=include must keep example_role_switched: {include_sql}"
        );

        let kind_sql = sql_for(RawActivityFilterParams {
            kind: Some("example_role_switched"),
            ..Default::default()
        });
        assert!(
            !kind_sql.contains("a.kind <> 'example_role_switched'"),
            "explicit kind=example_role_switched must keep it: {kind_sql}"
        );

        let exclude_with_kind_sql = sql_for(RawActivityFilterParams {
            reads: Some(ActivityReadFilter::Exclude),
            kind: Some("example_role_switched"),
            ..Default::default()
        });
        assert!(
            !exclude_with_kind_sql.contains("a.kind <> 'example_role_switched'"),
            "reads=exclude with explicit kind must keep example_role_switched: {exclude_with_kind_sql}"
        );
    }

    #[test]
    fn excluded_kinds_leave_those_events_out_and_must_be_known_kinds() {
        let sql_for = |params: RawActivityFilterParams<'_>| {
            let parsed = ParsedActivityFilters::parse(params).expect("valid filters");
            let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("WHERE a.workspace_id = ");
            qb.push_bind("ws-1");
            parsed.push_where(&mut qb);
            qb.sql().as_str().to_owned()
        };

        let default_sql = sql_for(RawActivityFilterParams::default());
        let without_sign_ins_sql = sql_for(RawActivityFilterParams {
            exclude_kind: Some("signed_in"),
            ..Default::default()
        });
        assert_eq!(
            without_sign_ins_sql.matches("a.kind = ANY(").count(),
            default_sql.matches("a.kind = ANY(").count() + 1,
            "an excluded kind adds one NOT (kind = ANY) predicate: {without_sign_ins_sql}"
        );

        let parsed = ParsedActivityFilters::parse(RawActivityFilterParams {
            exclude_kind: Some("signed_in,signed_out"),
            ..Default::default()
        })
        .expect("known kinds");
        assert_eq!(parsed.excluded_kinds, ["signed_in", "signed_out"]);
        assert!(
            ParsedActivityFilters::parse(RawActivityFilterParams {
                exclude_kind: Some("not_a_real_event_kind"),
                ..Default::default()
            })
            .is_err(),
            "an excluded kind that is not a known kind is rejected like `kind`"
        );
    }

    #[test]
    fn accepts_datadog_activity_kinds_and_connector_filter() {
        let parsed = ParsedActivityFilters::parse(RawActivityFilterParams {
            record_type: Some("connector"),
            kind: Some("datadog_collected,datadog_schedule_configured"),
            ..Default::default()
        })
        .expect("datadog activity filters");
        assert_eq!(
            parsed.kinds,
            vec!["datadog_collected", "datadog_schedule_configured"]
        );
        assert_eq!(parsed.record_types, vec![ActivityRecordType::Connector]);
        assert!(
            ActivityRecordType::Connector
                .type_sql()
                .contains("a.kind LIKE 'datadog_%'")
        );
    }

    #[test]
    fn accepts_retention_scheduler_actor_and_rejects_unknown_system_actors() {
        let single = ParsedActivityFilters::parse(RawActivityFilterParams {
            actor: Some(SYSTEM_RETENTION_ACTOR),
            ..Default::default()
        })
        .expect("retention scheduler actor must be accepted");
        assert_eq!(single.actors, vec![SYSTEM_RETENTION_ACTOR]);

        let combined = ParsedActivityFilters::parse(RawActivityFilterParams {
            actor: Some("system:retention-scheduler,priya,system"),
            ..Default::default()
        })
        .expect("combined actors including retention scheduler");
        assert_eq!(
            combined.actors,
            vec!["priya", "system", SYSTEM_RETENTION_ACTOR]
        );

        for bad_actor in [
            "system:bogus",
            "system:",
            "other:retention-scheduler",
            "system:retention-scheduler:extra",
        ] {
            let err = match ParsedActivityFilters::parse(RawActivityFilterParams {
                actor: Some(bad_actor),
                ..Default::default()
            }) {
                Ok(_) => panic!("unknown colon actor {bad_actor} must be rejected"),
                Err(err) => err,
            };
            assert_eq!(err.status(), axum::http::StatusCode::BAD_REQUEST);
        }

        for query in ["Retention scheduler", SYSTEM_RETENTION_ACTOR] {
            let parsed = ParsedActivityFilters::parse(RawActivityFilterParams {
                q: Some(query),
                ..Default::default()
            })
            .expect("valid retention scheduler text search");
            let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("WHERE a.workspace_id = ");
            qb.push_bind("ws-1");
            parsed.push_where(&mut qb);
            let sql = qb.sql();
            let sql = sql.as_str();
            assert!(
                sql.contains("OR COALESCE(a.actor_member_id, a.member_id) = $"),
                "expected retention scheduler actor match in search SQL for {query:?}: {sql}"
            );
        }
    }
}
