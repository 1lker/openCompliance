//! The filters of the change register, shared by its list and by the actions over every change they match.

use chrono::NaiveDate;
use sqlx::{Arguments as _, postgres::PgArguments};

use super::{
    model::{
        ChangeCategory, ChangeSource, ChangeState, ChangeType, ChangeWork, ChangeWorkState,
        ListChangesQuery, MatchingChanges, valid_day,
    },
    store::{ViewerScope, approver_visible_sql, reviewer_sampled_sql, viewer_scope},
};
use crate::{
    AppError,
    access::Member,
    config::DueSoonWindow,
    control_register::work_date_state,
    errors::{database_unavailable, invalid},
    limits::TITLE_MAX,
    route_guard::MANAGE_PROGRAM,
    validation::positive_id,
};

/// The day the implementation of change `c` was planned for, which is its deadline in My work.
pub const IMPLEMENTATION_DUE_SQL: &str = "(c.planned_at AT TIME ZONE 'UTC')::date";

/// SQL predicate: change `c` is approved and nobody recorded its implementation, and `work` asks for it.
/// `viewer` is the parameter that holds the signed-in member.
pub fn unrecorded_sql(work: ChangeWork, viewer: &str) -> String {
    let requester_records = format!(
        "EXISTS (SELECT 1 FROM workspace_members requester
                 WHERE requester.workspace_id = c.workspace_id
                   AND requester.member_id = c.requester_member_id
                   AND {})",
        MANAGE_PROGRAM.member_sql("requester"),
    );
    let asked = match work {
        ChangeWork::Mine => {
            format!(" AND (c.requester_member_id = {viewer} OR NOT {requester_records})")
        }
        ChangeWork::Everyone => String::new(),
        ChangeWork::NoOwner => format!(" AND NOT {requester_records}"),
    };
    format!("c.state = 'approved' AND c.implemented_at IS NULL{asked}")
}

/// The system change `c` was made to, which the search reads; the register's own select has it already.
pub(super) const SYSTEM_JOIN: &str = "LEFT JOIN program_scope_current_entries scope
    ON (scope.workspace_id, scope.id) = (c.workspace_id, c.system_scope_entry_id)";

/// The register's filters after validation.
pub(super) struct ChangeFilter {
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    state: Option<ChangeState>,
    change_type: Option<ChangeType>,
    category: Option<ChangeCategory>,
    system_id: Option<i64>,
    source: Option<ChangeSource>,
    search: Option<String>,
    work: Option<ChangeWork>,
    work_state: Option<ChangeWorkState>,
}

impl ChangeFilter {
    pub(super) fn of_list(query: &ListChangesQuery) -> Result<Self, AppError> {
        Self {
            from: query.from,
            to: query.to,
            state: query.state,
            change_type: query.change_type,
            category: query.category,
            system_id: query
                .system_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(positive_id)
                .transpose()?,
            source: query.source,
            search: query.q.clone(),
            work: query.work,
            work_state: query.work_state,
        }
        .checked()
    }

    /// Whether the filters show approved changes alone, the only ones that can end as not carried out.
    pub(super) fn only_approved(&self) -> bool {
        self.state == Some(ChangeState::Approved)
    }

    /// The approved changes among those the filters match.
    pub(super) fn of_approved(matching: &MatchingChanges) -> Result<Self, AppError> {
        Self {
            from: matching.from,
            to: matching.to,
            state: Some(ChangeState::Approved),
            change_type: matching.change_type,
            category: matching.category,
            system_id: None,
            source: matching.source,
            search: matching.q.clone(),
            work: matching.work,
            work_state: matching.work_state,
        }
        .checked()
    }

    fn checked(mut self) -> Result<Self, AppError> {
        self.from = self.from.map(valid_day).transpose()?;
        self.to = self.to.map(valid_day).transpose()?;
        self.search = self
            .search
            .map(|search| search.trim().to_owned())
            .filter(|search| !search.is_empty());
        let reversed = matches!((self.from, self.to), (Some(from), Some(to)) if from > to);
        let unreadable = self
            .search
            .as_ref()
            .is_some_and(|search| search.contains('\0') || search.chars().count() > TITLE_MAX);
        if reversed || unreadable || (self.work_state.is_some() && self.work.is_none()) {
            return Err(invalid());
        }
        Ok(self)
    }

    /// The condition on change `c`, joined with `SYSTEM_JOIN`, over the ten values `arguments` binds.
    pub(super) fn sql(&self, member: &Member, window: Option<DueSoonWindow>) -> String {
        let scope = match viewer_scope(member) {
            ViewerScope::Workspace => "$10::text IS NOT NULL".to_owned(),
            ViewerScope::Participant(_) => "c.requester_member_id = $10".to_owned(),
            ViewerScope::Approver(_) => approver_visible_sql("$10"),
            ViewerScope::Reviewer(_) => reviewer_sampled_sql("$10"),
        };
        let work = self.work.map_or_else(String::new, |work| {
            format!("AND {}", unrecorded_sql(work, "$10"))
        });
        let work_state = self.work_state.map_or_else(String::new, |state| {
            let days = window.map_or_else(
                || "NULL::int".to_owned(),
                |window| window.days().to_string(),
            );
            format!(
                "AND CASE WHEN c.planned_at IS NULL THEN 'waiting' ELSE {} END = '{}'",
                work_date_state(IMPLEMENTATION_DUE_SQL, &days),
                state.as_str(),
            )
        });
        format!(
            "WHERE c.workspace_id = $1
               AND ($2::date IS NULL OR (COALESCE(c.actual_at, c.planned_at, c.created_at) AT TIME ZONE 'UTC')::date >= $2)
               AND ($3::date IS NULL OR (COALESCE(c.actual_at, c.planned_at, c.created_at) AT TIME ZONE 'UTC')::date <= $3)
               AND ($4::change_record_state IS NULL OR c.state = $4)
               AND ($5::change_record_type IS NULL OR c.change_type = $5)
               AND ($6::change_record_category IS NULL OR c.category = $6)
               AND ($7::bigint IS NULL OR c.system_scope_entry_id = $7)
               AND ($8::change_record_source IS NULL OR c.source = $8)
               AND ($9::text IS NULL
                    OR strpos(lower(c.title), lower($9)) > 0
                    OR strpos(lower(c.description), lower($9)) > 0
                    OR strpos(lower(COALESCE(c.linked_ticket_ref, '')), lower($9)) > 0
                    OR strpos(lower(COALESCE(c.external_ref, '')), lower($9)) > 0
                    OR strpos(lower(COALESCE(c.source_name, '')), lower($9)) > 0
                    OR strpos(lower(COALESCE(scope.name, '')), lower($9)) > 0)
               AND {scope}
               {work}
               {work_state}"
        )
    }

    pub(super) fn arguments(&self, member: &Member) -> Result<PgArguments, AppError> {
        let mut arguments = PgArguments::default();
        let bound = (|| {
            arguments.add(&member.workspace_id)?;
            arguments.add(self.from)?;
            arguments.add(self.to)?;
            arguments.add(self.state)?;
            arguments.add(self.change_type)?;
            arguments.add(self.category)?;
            arguments.add(self.system_id)?;
            arguments.add(self.source)?;
            arguments.add(self.search.as_deref())?;
            arguments.add(&member.member_id)
        })();
        bound.map_err(|error| database_unavailable(sqlx::Error::Encode(error)))?;
        Ok(arguments)
    }
}
