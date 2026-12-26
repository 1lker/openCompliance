//! How a control is evidenced and how often: its evidence type (cadence), the automated test
//! that checks it, calendar interval, grace window and the person asked for each period's
//! evidence. The rules for freshness and periods live here so readiness, the period list and the
//! recurring-request job share one definition.

use open_compliance_core::invalid_field::{invalid_field, missing_field};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::{
    PartialSchema, ToSchema,
    openapi::{
        RefOr,
        schema::{ObjectBuilder, OneOfBuilder, Ref, Schema, Type},
    },
};

use super::{
    TODAY_UTC,
    evidence_items::records::control_records_sql,
    evidence_links::{link_is_evidence, recorded_link_is_evidence},
};
use crate::{
    AppError, ErrorCode, access,
    checks::standing_failure,
    errors::invalid_code,
    route_guard::{ASSIGNED_WORK, Admits},
    test_catalog, valid_id,
};

pub mod job;
pub mod periods;

/// Members a control's evidence schedule may name: internal members the matrix lets answer the
/// work assigned to them. A participant answers a request sent to them but is never named here.
pub(crate) const SCHEDULE_ASSIGNEES: Admits = ASSIGNED_WORK;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceCadence {
    /// A check runs continuously and its receipts are the evidence.
    ContinuousAutomated,
    /// Someone provides evidence once per calendar interval.
    PeriodicManual,
    /// Evidence is recorded when the event happens.
    EventDriven,
    /// An approved policy is the evidence.
    Policy,
    /// Design evidence recorded once; it stays current until the control revision changes.
    OneTimeDesign,
}

impl EvidenceCadence {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ContinuousAutomated => "continuous_automated",
            Self::PeriodicManual => "periodic_manual",
            Self::EventDriven => "event_driven",
            Self::Policy => "policy",
            Self::OneTimeDesign => "one_time_design",
        }
    }
}

/// The register filter on the evidence type: one type, or the controls without one.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CadenceFilter {
    /// Controls whose definition sets no evidence type.
    NotSet,
    #[serde(untagged)]
    Is(EvidenceCadence),
}

/// In the contract, inline where the filter is a parameter: an evidence type, or `not_set`.
impl PartialSchema for CadenceFilter {
    fn schema() -> RefOr<Schema> {
        OneOfBuilder::new()
            .item(Ref::from_schema_name(EvidenceCadence::name()))
            .item(
                ObjectBuilder::new()
                    .schema_type(Type::String)
                    .enum_values(Some([NOT_SET])),
            )
            .into()
    }
}

impl CadenceFilter {
    /// The value [`cadence_of`] gives a matching definition.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotSet => NOT_SET,
            Self::Is(cadence) => cadence.as_str(),
        }
    }
}

const NOT_SET: &str = "not_set";

/// SQL: the evidence type of a definition document (an SQL expression) as the register filter
/// compares it, `not_set` when the definition has none.
pub(crate) fn cadence_of(definition: &str) -> String {
    format!("COALESCE({definition}->>'evidenceCadence', '{NOT_SET}')")
}

/// Calendar-aligned collection intervals: months, quarters, half years and years.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceInterval {
    Monthly,
    Quarterly,
    HalfYearly,
    Yearly,
}

impl EvidenceInterval {
    /// Calendar months in one interval.
    pub const fn months(self) -> u32 {
        match self {
            Self::Monthly => 1,
            Self::Quarterly => 3,
            Self::HalfYearly => 6,
            Self::Yearly => 12,
        }
    }

    /// The interval as the database and the API spell it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Monthly => "monthly",
            Self::Quarterly => "quarterly",
            Self::HalfYearly => "half_yearly",
            Self::Yearly => "yearly",
        }
    }

    /// Days in the shortest period of this interval (February, a quarter starting in January,
    /// the first half of a common year, a common year).
    const fn shortest_period_days(self) -> i32 {
        match self {
            Self::Monthly => 28,
            Self::Quarterly => 90,
            Self::HalfYearly => 181,
            Self::Yearly => 365,
        }
    }
}

/// The evidence fields of a control definition. All are absent on controls that declare no
/// evidence type; such controls keep counting any evidence on their current revision.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceSchedule {
    #[serde(default, deserialize_with = "evidence_cadence")]
    pub(super) evidence_cadence: Option<EvidenceCadence>,
    /// The test that checks a continuous automated control, with its version, such as
    /// `google-workspace.selected-super-admin-2sv@1`. Optional, only for that type, and always
    /// a test this release knows.
    automated_rule: Option<String>,
    /// Required for periodic manual evidence, absent otherwise.
    #[serde(default, deserialize_with = "evidence_interval")]
    evidence_interval: Option<EvidenceInterval>,
    /// Days after a period starts during which the previous period's evidence still keeps the
    /// control due soon rather than stale. Absent means no grace window.
    evidence_grace_days: Option<i32>,
    /// Operator asked for each period's evidence; the control owner when absent.
    evidence_assignee_member_id: Option<String>,
}

open_compliance_core::named_fields! {
    evidence_cadence: Option<EvidenceCadence> = "evidenceCadence",
    evidence_interval: Option<EvidenceInterval> = "evidenceInterval",
}

impl EvidenceSchedule {
    /// A control of `cadence` checked by `automated_rule`, collecting evidence every `interval`.
    /// No grace window, and the control owner is asked for each period's evidence.
    pub(crate) fn new(
        cadence: EvidenceCadence,
        interval: Option<EvidenceInterval>,
        automated_rule: Option<&str>,
    ) -> Self {
        Self {
            evidence_cadence: Some(cadence),
            automated_rule: automated_rule.map(str::to_owned),
            evidence_interval: interval,
            evidence_grace_days: None,
            evidence_assignee_member_id: None,
        }
    }

    /// Trims the automated test and refuses a test the release does not know, and any field
    /// sent with an evidence type that does not use it.
    pub(super) fn normalize(&mut self) -> Result<(), AppError> {
        self.automated_rule = self
            .automated_rule
            .as_deref()
            .map(str::trim)
            .filter(|rule| !rule.is_empty())
            .map(str::to_owned);
        if let Some(rule) = self.automated_rule.as_deref() {
            if test_catalog::rule_of(rule).is_none() {
                return Err(invalid_code(ErrorCode::AutomatedRuleUnknown));
            }
            if self.evidence_cadence != Some(EvidenceCadence::ContinuousAutomated) {
                return Err(invalid_field("automatedRule"));
            }
        }
        let periodic = self.evidence_cadence == Some(EvidenceCadence::PeriodicManual);
        if periodic && self.evidence_interval.is_none() {
            return Err(missing_field("evidenceInterval"));
        }
        if !periodic && self.evidence_interval.is_some() {
            return Err(invalid_field("evidenceInterval"));
        }
        if let Some(days) = self.evidence_grace_days {
            let Some(interval) = self.evidence_interval else {
                return Err(invalid_field("evidenceGraceDays"));
            };
            if days < 0 {
                return Err(invalid_field("evidenceGraceDays"));
            }
            if days >= interval.shortest_period_days() {
                return Err(invalid_code(ErrorCode::EvidenceGraceTooLong));
            }
        }
        match &self.evidence_assignee_member_id {
            Some(member) if !periodic || !valid_id(member) => {
                Err(invalid_field("evidenceAssigneeMemberId"))
            }
            _ => Ok(()),
        }
    }

    /// A named assignee must be an operator of the workspace when the schedule is saved.
    pub(super) async fn require_assignee(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<(), AppError> {
        match &self.evidence_assignee_member_id {
            Some(member) => {
                access::require_admitted_member(connection, workspace, member, &SCHEDULE_ASSIGNEES)
                    .await
            }
            None => Ok(()),
        }
    }

    pub(super) fn cadence(&self) -> Option<&'static str> {
        self.evidence_cadence.map(EvidenceCadence::as_str)
    }

    pub(super) fn interval(&self) -> Option<&'static str> {
        self.evidence_interval.map(EvidenceInterval::as_str)
    }

    pub(super) fn grace_days(&self) -> Option<i32> {
        self.evidence_grace_days
    }

    pub(super) fn assignee(&self) -> Option<&str> {
        self.evidence_assignee_member_id.as_deref()
    }

    /// Asks `to` for each period's evidence when `from` is the member asked.
    pub(super) fn hand_over_assignee(&mut self, from: &str, to: &str) {
        if self.evidence_assignee_member_id.as_deref() == Some(from) {
            self.evidence_assignee_member_id = Some(to.to_owned());
        }
    }

    pub(super) fn automated_rule(&self) -> Option<&str> {
        self.automated_rule.as_deref()
    }
}

/// How recent a control's evidence is, computed on the server against its clock.
#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FreshnessState {
    /// Evidence covers the current period (or, without a periodic schedule, exists and is valid).
    Current,
    /// The current period has no evidence yet, the previous period has, and the grace window is open.
    DueSoon,
    /// Evidence exists but none counts for the current period.
    Stale,
    /// No evidence on the current control revision and, for recurring evidence, none that counts
    /// for the previous period while the grace window is open.
    NeverProvided,
}

impl FreshnessState {
    /// The value [`freshness_join`] gives a control in this state.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::DueSoon => "due_soon",
            Self::Stale => "stale",
            Self::NeverProvided => "never_provided",
        }
    }
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Freshness {
    pub(crate) state: FreshnessState,
    /// Due date while due soon; otherwise the date of the latest evidence. Null when never provided.
    #[schema(required = true)]
    pub(crate) date: Option<chrono::NaiveDate>,
}

/// The UTC day the evidence rules are applied on, and the time before which a record must have
/// been made to count, both as SQL expressions. Today with every record is [`OnDay::TODAY`]; a
/// framework's readiness as of a closed audit period's last day passes that day and the start of
/// the next one, so evidence recorded after the day does not change the answer.
#[derive(Clone, Copy)]
pub struct OnDay<'a> {
    /// A date expression.
    pub(crate) day: &'a str,
    /// A `timestamptz` expression; a record made at or after it is left out. A `NULL` value, or
    /// `None`, keeps every record.
    pub(crate) recorded_before: Option<&'a str>,
    /// A relation holding the results the controls' own tests had at the cut-off, one row per
    /// test, with the columns of [`control_test_results`] and `provider`. `None` leaves own tests
    /// out of a past day; today always reads today's results.
    pub(crate) recorded_tests: Option<&'a str>,
    /// The relation [`current_tests_cte`] defines, for a query that reads many controls: today's
    /// results of their own tests come from it. `None` reads them for each control.
    pub(crate) current_tests: Option<&'a str>,
}

impl OnDay<'_> {
    pub const TODAY: OnDay<'static> = OnDay {
        day: TODAY_UTC,
        recorded_before: None,
        recorded_tests: None,
        current_tests: None,
    };

    /// SQL: today's results of the control's own tests ([`control_test_results`]), from
    /// `current_tests` when the query defines it.
    pub(crate) fn own_test_results(&self, workspace: &str, control: &str) -> String {
        self.current_tests.map_or_else(
            || control_test_results(workspace, control),
            |current| {
                format!(
                    "SELECT current.* FROM {current} current WHERE current.control_id={control}"
                )
            },
        )
    }

    /// SQL: ` AND <column> was recorded before the cut-off`, or nothing without one.
    fn recorded(&self, column: &str) -> String {
        self.recorded_before.map_or_else(String::new, |before| {
            format!(" AND ({before} IS NULL OR {column}<{before})")
        })
    }

    /// SQL: `AND` the pin or linked check `link` still stood at the cut-off.
    fn standing(&self, link: &str) -> String {
        format!(" AND {}", super::standing_link(link, self.recorded_before))
    }

    /// SQL: a control's evidence schedule periods that start by `through` (a date expression),
    /// from the control definitions recorded before the cut-off: a schedule set after it adds
    /// no period.
    pub(crate) fn schedule_periods(&self, workspace: &str, control: &str, through: &str) -> String {
        match self.recorded_before {
            None => format!("control_evidence_schedule_periods({workspace},{control},{through})"),
            Some(before) => format!(
                "control_evidence_schedule_periods_on({workspace},{control},{through},
                                                      COALESCE({before},'infinity'::timestamptz))"
            ),
        }
    }
}

/// Which linked check results are evidence for a period.
#[derive(Clone, Copy)]
enum CheckResults {
    /// Every reported result: a failed or insufficient check still dates its period, as freshness
    /// counts it. One that counts as not applicable since dates none
    /// ([`link_is_evidence`]).
    Reported,
    /// Passed results only. A person's evidence request closes on these alone: incomplete evidence
    /// never passes by default. A pass that a later failure had already replaced when it was linked
    /// closes none; one linked before the failure still settles the requests of its period.
    Passed,
}

impl CheckResults {
    /// SQL predicate on a linked check row `link` (`control_evidence_links`) at `on`'s cut-off.
    fn predicate(self, on: OnDay<'_>) -> String {
        match self {
            Self::Reported => match (on.recorded_before, on.recorded_tests) {
                (Some(before), None) => recorded_link_is_evidence("link", before),
                (before, _) => link_is_evidence("link", before),
            },
            Self::Passed => format!(
                "link.result='passed' AND NOT EXISTS ({})",
                standing_failure(
                    "link.workspace_id",
                    "link.check_id",
                    "link.checked_at",
                    Some("link.linked_at"),
                )
            ),
        }
    }
}

/// SQL: the tests that check a control, by rule ID without its version: the automated test of
/// its current definition, the connector tests of the starter entry it was adopted from
/// ([`starter_entry_rules`]) and the rule of each active evidence item.
/// With `on`'s cut-off, the definitions recorded before it.
pub fn control_test_rules(workspace: &str, control: &str, on: OnDay<'_>) -> String {
    let revised = on.recorded("r.revised_at");
    let item_created = on.recorded("item.created_at");
    let version_recorded = on.recorded("version.recorded_at");
    let starter_rules = starter_entry_rules(workspace, control, on);
    let custom_active = on.recorded_before.map_or_else(
        || "custom.retired_at IS NULL".to_owned(),
        |before| format!("(custom.retired_at IS NULL OR custom.retired_at>={before})"),
    );
    format!(
        "SELECT DISTINCT split_part(named.rule,'@',1) AS rule_id FROM (
             SELECT COALESCE(latest.definition,jsonb_build_object('automatedRule',pc.automated_rule))->>'automatedRule' AS rule
             FROM program_controls pc
             LEFT JOIN LATERAL (
                 SELECT r.definition FROM program_control_revisions r
                 WHERE (r.workspace_id,r.control_id)=(pc.workspace_id,pc.id){revised}
                 ORDER BY r.revision DESC LIMIT 1
             ) latest ON TRUE
             WHERE (pc.workspace_id,pc.id)=({workspace},{control})
             UNION ALL
             {starter_rules}
             UNION ALL
             SELECT item_latest.definition->>'rule' FROM control_evidence_items item
             CROSS JOIN LATERAL (
                 SELECT r.definition,r.status FROM control_evidence_item_revisions r
                 WHERE (r.workspace_id,r.item_id)=(item.workspace_id,item.id){revised}
                 ORDER BY r.revision DESC LIMIT 1
             ) item_latest
             WHERE (item.workspace_id,item.control_id)=({workspace},{control})
               AND item_latest.status='active'{item_created}
             UNION ALL
             -- A custom test on connected data names the controls it checks, in each version.
             SELECT custom.id FROM custom_rules custom
             CROSS JOIN LATERAL (
                 SELECT version.conditions,version.control_ids FROM custom_rule_versions version
                 WHERE (version.workspace_id,version.rule_id)=(custom.workspace_id,custom.id){version_recorded}
                 ORDER BY version.version DESC LIMIT 1
             ) named_by
             WHERE custom.workspace_id={workspace} AND named_by.conditions IS NOT NULL
               AND {custom_active} AND {control}=ANY(named_by.control_ids)
         ) named
         WHERE named.rule IS NOT NULL AND named.rule<>''"
    )
}

/// SQL: the connector tests of the starter entry a control was adopted from. Today they are the ones
/// the library of the running build names (`shipped_starter_control_tests`), so a test added for a
/// new connector counts without anyone applying a library update, and one the library dropped no
/// longer does. An entry without a row there, such as one that left the library before the table
/// existed, keeps the tests it was adopted with. A past day has the tests of the adoption and those
/// this installation had then, without the ones dropped by then, so an update changes no earlier day.
fn starter_entry_rules(workspace: &str, control: &str, on: OnDay<'_>) -> String {
    let (standing, not_replaced) = on.recorded_before.map_or_else(
        || ("shipped.removed_at IS NULL".to_owned(), String::new()),
        |before| {
            (
                format!(
                    "({before} IS NULL OR shipped.added_at<{before})
               AND (shipped.removed_at IS NULL OR shipped.removed_at>={before})"
                ),
                format!(
                    " AND known.rule_id=split_part(tests.rule,'@',1) AND known.removed_at<{before}"
                ),
            )
        },
    );
    format!(
        "SELECT shipped.rule_id FROM control_adoption_entries entry
             JOIN shipped_starter_control_tests shipped ON shipped.entry_id=entry.library_entry_id
             WHERE (entry.workspace_id,entry.control_id)=({workspace},{control}) AND {standing}
             UNION ALL
             SELECT tests.rule FROM control_adoption_entries entry
             CROSS JOIN LATERAL jsonb_array_elements_text(
                 CASE WHEN jsonb_typeof(entry.library_entry->'connectorTests')='array'
                      THEN entry.library_entry->'connectorTests' ELSE '[]'::jsonb END
             ) AS tests(rule)
             WHERE (entry.workspace_id,entry.control_id)=({workspace},{control})
               AND NOT EXISTS (SELECT 1 FROM shipped_starter_control_tests known
                               WHERE known.entry_id=entry.library_entry_id{not_replaced})"
    )
}

/// SQL: the current result of each of the control's own tests ([`control_test_rules`]), read as
/// the Tests page reads a test: its worst result across the latest run on each of its targets
/// (`live_connector_heads`, imported Prowler findings left out, and a pass that no longer counts,
/// `result_counts`, left out as no result; a pass while a connected AWS account was never read, or a
/// repository, subscription or project not since it was added or is back, counts as insufficient
/// evidence, and so does that repository's own old result; a failing or insufficient run
/// holds the control back until a later run on its target replaces it), with that run's `check_id`,
/// `title` and `checked_at`, the time of its newest run as `latest_at`, and the test's `rule_id` and `provider`. A removed check, a run
/// that was not applicable and a test the workspace does not count (`test_rule_needed`, read once per test) are left out. These are
/// today's results only: a past day reads the ones its caller recorded ([`recorded_test_results`]),
/// or the checks attached to the control alone.
/// A pull request that passed proves nothing about the ones that were not read, so while a
/// repository's latest scheduled run did not read its whole window the pull requests' passes read
/// as insufficient evidence ([`unread_github_window`]).
///
/// A query that reads many controls judges each test once with [`current_tests_cte`]. Others may read
/// this for every control of a list, so each `OFFSET 0` keeps the read on the indexes of the
/// control's own rules and checks. Without them PostgreSQL overestimates the rows and scans every
/// live result and every check of the workspace once per control.
pub(crate) fn control_test_results(workspace: &str, control: &str) -> String {
    test_results(
        workspace,
        &control_test_rules(workspace, control, OnDay::TODAY),
    )
}

/// SQL: `WITH` items that end in `relation`, which holds the [`control_test_results`] of every
/// control in the `bigint[]` expression `controls`, with its `control_id`. Many controls share a
/// test, and this judges each test once, not once for each control.
pub fn current_tests_cte(relation: &str, workspace: &str, controls: &str) -> String {
    let rules = control_test_rules(workspace, "asked.id", OnDay::TODAY);
    let results = test_results(
        workspace,
        &format!("SELECT DISTINCT rule_id FROM {relation}_rules"),
    );
    format!(
        "{relation}_rules AS MATERIALIZED (
             SELECT asked.id AS control_id,named.rule_id
             FROM unnest({controls}::bigint[]) asked(id) CROSS JOIN LATERAL ({rules}) named
         ), {relation}_results AS MATERIALIZED ({results}), {relation} AS MATERIALIZED (
             SELECT named.control_id,results.*
             FROM {relation}_rules named JOIN {relation}_results results ON results.rule_id=named.rule_id
         )"
    )
}

/// SQL: the results [`control_test_results`] describes, for the tests in the query `rules`, which
/// yields each `rule_id` once.
fn test_results(workspace: &str, rules: &str) -> String {
    let counts = crate::checks::result_counts(
        workspace,
        "counted.provider",
        "target.target_id",
        "ch.status::text",
        "ch.checked_at",
    );
    let unread = crate::checks::aws_account_unread(workspace, "listed.provider", "listed.rule_id");
    let repository_unread =
        crate::checks::repository_unread(workspace, "listed.provider", "listed.rule_id", None);
    let never_read =
        crate::checks::target_never_read(workspace, "listed.provider", "listed.rule_id");
    let target_unread = crate::checks::repository_unread(
        workspace,
        "counted.provider",
        "counted.rule_id",
        Some("target.target_id"),
    );
    format!(
        "SELECT DISTINCT ON (counted.provider,counted.rule_id)
                ch.id AS check_id,ch.title,judged.result,ch.checked_at,counted.rule_id,counted.provider,
                max(ch.checked_at) OVER (PARTITION BY counted.provider,counted.rule_id) AS latest_at
         FROM (
             -- Asked once per test, not once for each of its results.
             SELECT listed.provider,listed.rule_id,
                    listed.rule_id NOT LIKE 'custom.%' AND ({unread} OR {repository_unread} OR {never_read}) AS source_unread
             FROM (
                 SELECT source.provider,named.rule_id FROM ({rules}) named
                 CROSS JOIN LATERAL (
                     SELECT DISTINCT head.provider FROM live_connector_heads head
                     WHERE (head.workspace_id,head.rule_id)=({workspace},named.rule_id)
                     OFFSET 0
                 ) source
                 OFFSET 0
             ) listed
             WHERE test_rule_needed({workspace},listed.provider,listed.rule_id)
             OFFSET 0
         ) counted
         CROSS JOIN LATERAL (
             SELECT DISTINCT ON (head.target_id) head.target_id,head.check_id FROM live_connector_heads head
             WHERE (head.workspace_id,head.provider,head.rule_id)=({workspace},counted.provider,counted.rule_id)
               AND head.target_id NOT LIKE 'prowler:%'
             ORDER BY head.target_id,head.checked_at DESC,head.check_id DESC
         ) target
         CROSS JOIN LATERAL (
             SELECT recorded.id,recorded.title,recorded.status,recorded.checked_at,recorded.tombstoned_at
             FROM checks recorded
             WHERE (recorded.workspace_id,recorded.id)=({workspace},target.check_id)
             OFFSET 0
         ) ch
         CROSS JOIN LATERAL (SELECT {counts} AS counts OFFSET 0) standing
         CROSS JOIN LATERAL (
             -- A custom test counts what was not read itself, on its own target.
             SELECT CASE WHEN NOT standing.counts THEN 'insufficient_evidence'
                         WHEN ch.status::text='passed'
                              AND ((counted.rule_id='{pull_requests}' AND {unread_window})
                                   OR counted.source_unread)
                         THEN 'insufficient_evidence' ELSE ch.status::text END AS result
         ) judged
         WHERE ch.tombstoned_at IS NULL AND ch.status::text<>'not_applicable'
           AND (standing.counts OR (counted.rule_id NOT LIKE 'custom.%' AND {target_unread}))
         ORDER BY counted.provider,counted.rule_id,
                  CASE judged.result WHEN 'failed' THEN 0 WHEN 'insufficient_evidence' THEN 1 ELSE 2 END,
                  ch.checked_at DESC,ch.id",
        pull_requests = crate::connector_contract::github::RULE.id,
        unread_window = unread_github_window(workspace, "statement_timestamp()"),
    )
}

/// SQL condition: the attached check `linked`, as
/// [`counted_link_join`](super::evidence_links::counted_link_join) counts it, already says what the
/// test's result `own` says, so only one of them counts: both are the same check, or `own` is a later
/// result on the target of a linked failure that still stands. A pass that the test no longer reads as
/// passed, for example while another repository was never read, does not say it, and the test's own
/// result counts as well.
pub(crate) fn already_said(own: &str, linked: &str) -> String {
    format!(
        "({own}.check_id IN ({linked}.check_id, {linked}.newest_check_id)
          AND NOT ({own}.result='insufficient_evidence' AND {linked}.result='passed'))"
    )
}

/// SQL scalar expression (`bigint`): how many of the control's own tests ([`control_test_results`])
/// fail or lack evidence today, whether or not anyone attached the result to the control. A screen
/// that says a control's evidence is in order must read it beside the attached checks: other
/// evidence keeps the control's freshness current while its test fails.
pub fn own_tests_not_passing(workspace: &str, control: &str) -> String {
    format!(
        "(SELECT count(*)::bigint FROM ({}) own
          WHERE own.result IN ('failed','insufficient_evidence'))",
        control_test_results(workspace, control)
    )
}

/// SQL: whether, at the moment `at`, the latest scheduled GitHub run of any repository, among those of the last
/// [`PASS_COUNTS_DAYS`](crate::checks::PASS_COUNTS_DAYS) days, stopped before it read its whole window. The Tests page shows
/// that repository as insufficient evidence.
pub fn unread_github_window(workspace: &str, at: &str) -> String {
    format!(
        "EXISTS (
             SELECT 1 FROM (
                 SELECT DISTINCT ON (run.repository_id) run.complete
                 FROM github_scheduled_check_runs run
                 WHERE run.workspace_id={workspace}
                   AND run.recorded_at<={at} AND run.recorded_at>={at}-make_interval(days=>{days})
                 ORDER BY run.repository_id,run.id DESC
             ) latest_run
             WHERE NOT latest_run.complete
         )",
        days = crate::checks::PASS_COUNTS_DAYS,
    )
}

/// SQL: the results of the control's own tests on a past day, from the relation `recorded`
/// ([`OnDay::recorded_tests`]), which holds every test's result at the cut-off by the rule of
/// [`control_test_results`], without its title, which decides nothing. The tests are the ones the
/// control named by then.
pub(crate) fn recorded_test_results(
    workspace: &str,
    control: &str,
    recorded: &str,
    on: OnDay<'_>,
) -> String {
    format!(
        "SELECT recorded.check_id,''::text AS title,recorded.result,recorded.checked_at,
                recorded.rule_id,recorded.provider,recorded.latest_at
         FROM {recorded} recorded WHERE recorded.rule_id IN ({rules})",
        rules = control_test_rules(workspace, control, on),
    )
}

/// SQL: a control's evidence records (manual records, linked check results with `checks`, passing
/// restore drills and pinned document versions; a linked check that was not applicable is never
/// evidence) with the control revision they were recorded on, the dates they cover, the date the
/// activity happened and whether the record is still valid on `day`. `revision` limits them to one
/// control revision; `None` reads every revision. Only records made before `on`'s cut-off count.
fn dated_evidence(
    workspace: &str,
    control: &str,
    revision: Option<&str>,
    day: &str,
    on: OnDay<'_>,
    checks: CheckResults,
) -> String {
    let on_revision = |table: &str| {
        revision.map_or_else(String::new, |revision| {
            format!(" AND {table}.control_revision={revision}")
        })
    };
    let manual_revision = on_revision("manual") + &on.recorded("manual.recorded_at");
    let link_revision = on_revision("link") + &on.recorded("link.linked_at") + &on.standing("link");
    let drill_revision = on_revision("drill_link") + &on.recorded("drill_link.attached_at");
    let pin_revision = on_revision("pin") + &on.recorded("pin.pinned_at") + &on.standing("pin");
    let link_result = checks.predicate(on);
    format!(
        "SELECT manual.control_revision AS revision,
                daterange(COALESCE(manual.covers_from,manual.evidence_on),
                          COALESCE(manual.covers_to,manual.evidence_on),'[]') AS covers,
                manual.evidence_on AS dated_on,
                manual.valid_until IS NULL OR manual.valid_until>={day} AS valid
         FROM control_manual_evidence manual
         WHERE (manual.workspace_id,manual.control_id)=({workspace},{control}){manual_revision}
         UNION ALL
         SELECT link.control_revision,
                daterange((link.checked_at AT TIME ZONE 'UTC')::date,(link.checked_at AT TIME ZONE 'UTC')::date,'[]'),
                (link.checked_at AT TIME ZONE 'UTC')::date, TRUE
         FROM control_evidence_links link
         WHERE (link.workspace_id,link.control_id)=({workspace},{control}){link_revision}
           AND {link_result}
           AND NOT EXISTS (
               SELECT 1 FROM checks ch_t
               WHERE (ch_t.workspace_id,ch_t.id)=(link.workspace_id,link.check_id)
                 AND ch_t.tombstoned_at IS NOT NULL
           )
           AND NOT EXISTS (
               SELECT 1 FROM review_evidence_receipts r_t
               WHERE (r_t.workspace_id,r_t.check_id,r_t.evidence_revision_digest)
                   =(link.workspace_id,link.check_id,link.evidence_revision_digest)
                 AND r_t.tombstoned_at IS NOT NULL
           )
         UNION ALL
         SELECT drill_link.control_revision,
                daterange((drill.performed_at AT TIME ZONE 'UTC')::date,(drill.performed_at AT TIME ZONE 'UTC')::date,'[]'),
                (drill.performed_at AT TIME ZONE 'UTC')::date, TRUE
         FROM control_restore_drill_links drill_link
         JOIN restore_drills drill
           ON (drill.workspace_id,drill.id)=(drill_link.workspace_id,drill_link.restore_drill_id)
         WHERE (drill_link.workspace_id,drill_link.control_id)=({workspace},{control}){drill_revision}
           AND drill.verify_recovery_passed
         UNION ALL
         SELECT pin.control_revision,
                daterange(pin.evidence_on,pin.evidence_on,'[]'),
                pin.evidence_on, TRUE
         FROM control_document_pins pin
         WHERE (pin.workspace_id,pin.control_id)=({workspace},{control}){pin_revision}
           AND {}",
        super::APPLICABLE_PIN
    )
}

/// SQL: a one-row query of the control revision a schedule period `range` (a daterange
/// expression) is judged by, as `revision`, and whether that revision asks for recurring
/// evidence, as `recurring`. A period is judged by the definition in force on its last day. A
/// definition is in force from the UTC day it was recorded, as the schedule periods count it, so
/// the period under way follows the current revision and a period that ended before a revision
/// was recorded keeps the revision in force then.
fn period_revision(workspace: &str, control: &str, range: &str) -> String {
    period_revision_on(workspace, control, range, OnDay::TODAY)
}

/// [`period_revision`] from the revisions recorded before `on`'s cut-off.
fn period_revision_on(workspace: &str, control: &str, range: &str, on: OnDay<'_>) -> String {
    let recorded = on.recorded("later.revised_at");
    format!(
        "SELECT COALESCE(judged.revision,1) AS revision,
                COALESCE(CASE WHEN judged.revision IS NULL THEN original.evidence_cadence
                              ELSE judged.definition->>'evidenceCadence' END='periodic_manual',FALSE) AS recurring
         FROM program_controls original
         LEFT JOIN LATERAL (
             SELECT later.revision,later.definition FROM program_control_revisions later
             WHERE (later.workspace_id,later.control_id)=(original.workspace_id,original.id)
               AND (later.revised_at AT TIME ZONE 'UTC')::date<upper({range}){recorded}
             ORDER BY later.revision DESC LIMIT 1
         ) judged ON TRUE
         WHERE (original.workspace_id,original.id)=({workspace},{control})"
    )
}

/// SQL: every evidence record of any revision that covers part of the schedule period `range`
/// (a daterange expression) and is valid on the period's last day, or today while it is under
/// way, with the `revision` it was recorded on, whether that is the period's own revision
/// ([`period_revision`]) and whether it `counts` for the period. A record counts when it is on
/// the period's revision or a later one: evidence recorded under newer requirements still covers
/// a period that ended before them. A record on an earlier revision never counts.
fn period_evidence(workspace: &str, control: &str, range: &str) -> String {
    period_evidence_on(
        workspace,
        control,
        range,
        OnDay::TODAY,
        CheckResults::Reported,
    )
}

/// [`period_evidence`] on `on`'s day, from the records made before its cut-off, with the linked
/// check results `checks` admits.
fn period_evidence_on(
    workspace: &str,
    control: &str,
    range: &str,
    on: OnDay<'_>,
    checks: CheckResults,
) -> String {
    let dated = dated_evidence(
        workspace,
        control,
        None,
        &format!("LEAST(upper({range})-1,{})", on.day),
        on,
        checks,
    );
    let judged = period_revision_on(workspace, control, range, on);
    format!(
        "SELECT dated.revision,dated.revision=period_revision.revision AS own,
                dated.revision>=period_revision.revision AS counts
         FROM ({dated}) dated CROSS JOIN ({judged}) period_revision
         WHERE dated.valid AND dated.covers && {range}"
    )
}

/// SQL: the one answer for the schedule period `range` (a daterange expression): `not_required`
/// when the revision it is judged by ([`period_revision`]) asks for no recurring evidence,
/// `covered` when evidence counts for it under [`period_evidence`], and `uncovered` otherwise.
/// The period list and freshness (and so readiness and Needs attention) read it, and the
/// recurring-request job reads its passing form ([`passing_period_answer`]): a period with no
/// requirement is never a gap, never requested, and never counts as covered.
fn period_answer(workspace: &str, control: &str, range: &str) -> String {
    period_answer_on(workspace, control, range, OnDay::TODAY)
}

/// [`period_answer`] on `on`'s day, from the records made before its cut-off.
pub(crate) fn period_answer_on(
    workspace: &str,
    control: &str,
    range: &str,
    on: OnDay<'_>,
) -> String {
    period_answer_counting(workspace, control, range, on, CheckResults::Reported)
}

/// [`period_answer`] from passing evidence alone: a linked check counts only when it passed, and
/// manual records, passing restore drills and pinned documents count as they do there. A person's
/// evidence request for the period closes on this answer, never on [`period_answer`]: a failed or
/// insufficient check still covers the period for freshness, but it never settles a request.
///
/// Each linked result counts on its own, so a later result does not undo an earlier one: a
/// passing check keeps the request closed when a failed check for the same period is linked
/// after it, because the passing evidence still stands for that period (a new period asks
/// again). A passed custom-rule result keeps counting after its rule is no longer reported, as
/// the result recorded when it ran. Only a pass already replaced by a later failure of the same
/// test on the same target when it was linked settles nothing. The recurring-request job reads the same answer, so a
/// failed check linked before the period's request is created does not stop it.
pub(crate) fn passing_period_answer(workspace: &str, control: &str, range: &str) -> String {
    period_answer_counting(
        workspace,
        control,
        range,
        OnDay::TODAY,
        CheckResults::Passed,
    )
}

/// [`period_answer_on`] with the linked check results `checks` admits.
fn period_answer_counting(
    workspace: &str,
    control: &str,
    range: &str,
    on: OnDay<'_>,
    checks: CheckResults,
) -> String {
    format!(
        "(SELECT CASE WHEN NOT judged.recurring THEN 'not_required'
                      WHEN EXISTS (SELECT 1 FROM ({evidence}) counted WHERE counted.counts) THEN 'covered'
                      ELSE 'uncovered'
                 END
          FROM ({judged}) judged)",
        evidence = period_evidence_on(workspace, control, range, on, checks),
        judged = period_revision_on(workspace, control, range, on),
    )
}

/// SQL: a `LEFT JOIN LATERAL` yielding `freshness` (a [`FreshnessState`] value) and
/// `freshness_on` for the control revision named by the given column expressions, whose
/// definition document is `definition`. The current and previous periods are the latest two of
/// the control's schedule periods, and whether each is covered is [`period_answer`], so
/// freshness and the period list give one answer per period. That answer decides first: a
/// current-revision record is only read when neither period gives one. A control without
/// recurring manual evidence is also current today while its own tests ([`control_test_results`])
/// pass and none fails, or while an approved policy or statement in force stands behind one of its
/// items; neither ever settles a recurring period. This is the one
/// rule for whether a control counts as evidenced: readiness, its counts and Needs attention all
/// read it.
pub fn freshness_join(workspace: &str, control: &str, revision: &str, definition: &str) -> String {
    freshness_join_on(workspace, control, revision, definition, OnDay::TODAY)
}

/// [`freshness_join`] on `on`'s day, from the records made before its cut-off: the freshness a
/// control had on that day. `revision` and `definition` name the revision in force then. A
/// control whose schedule lists no period by that day (a starter control's schedule filled in
/// later, from `evidence_schedule_since`) is judged as one without recurring evidence, so it is
/// never stale for a schedule it did not have yet.
pub(crate) fn freshness_join_on(
    workspace: &str,
    control: &str,
    revision: &str,
    definition: &str,
    on: OnDay<'_>,
) -> String {
    let dated = dated_evidence(
        workspace,
        control,
        Some(revision),
        "schedule.day",
        on,
        CheckResults::Reported,
    );
    let covers_current = period_answer_on(workspace, control, "period.current_period", on);
    let covers_previous = period_answer_on(workspace, control, "period.previous_period", on);
    let periods = on.schedule_periods(workspace, control, "schedule.day");
    // A control without recurring manual evidence is evidenced today while its own tests pass on
    // every target they read and none fails; a past day reads only the evidence recorded for it,
    // and its own tests only when the caller hands their results of that day.
    let today = on
        .recorded_before
        .map_or_else(|| "TRUE".to_owned(), |before| format!("{before} IS NULL"));
    let own_results = match on.recorded_tests {
        None => format!(
            "SELECT * FROM ({}) results WHERE {today}",
            on.own_test_results(workspace, control)
        ),
        Some(recorded) => recorded_test_results(workspace, control, recorded, on),
    };
    let own_tests = format!(
        "SELECT CASE WHEN bool_and(own.result='passed')
                     THEN max((own.latest_at AT TIME ZONE 'UTC')::date) END AS latest
         FROM ({own_results}) own
         WHERE NOT schedule.periodic"
    );
    // An approved policy says what is done, not that it was done in a period.
    let records = control_records_sql(workspace, control, on.recorded_before);
    format!(
        "LEFT JOIN LATERAL (
            SELECT CASE
                       WHEN period.scheduled AND evidence.covers_current THEN 'current'
                       WHEN period.scheduled
                            AND schedule.day < lower(period.current_period)+schedule.grace_days
                            AND evidence.covers_previous THEN 'due_soon'
                       WHEN evidence.latest IS NULL AND own.latest IS NULL THEN 'never_provided'
                       WHEN NOT period.scheduled THEN
                           CASE WHEN evidence.any_valid OR own.latest IS NOT NULL THEN 'current' ELSE 'stale' END
                       ELSE 'stale'
                   END AS freshness,
                   CASE
                       WHEN period.scheduled AND NOT evidence.covers_current
                            AND schedule.day < lower(period.current_period)+schedule.grace_days
                            AND evidence.covers_previous THEN lower(period.current_period)+schedule.grace_days
                       ELSE GREATEST(evidence.latest,own.latest)
                   END AS freshness_on
            FROM (
                SELECT COALESCE({definition}->>'evidenceCadence'='periodic_manual',FALSE) AS periodic,
                       COALESCE(({definition}->>'evidenceGraceDays')::integer,0) AS grace_days,
                       {day} AS day
            ) schedule
            CROSS JOIN LATERAL (
                SELECT (array_agg(listed ORDER BY lower(listed) DESC))[1] AS current_period,
                       (array_agg(listed ORDER BY lower(listed) DESC))[2] AS previous_period,
                       count(listed)>0 AS scheduled
                FROM {periods} listed
                WHERE schedule.periodic
            ) period
            CROSS JOIN LATERAL (
                SELECT max(dated.dated_on) AS latest,
                       bool_or(dated.valid) AS any_valid,
                       {covers_current}='covered' AS covers_current,
                       {covers_previous}='covered' AS covers_previous
                FROM (
                    SELECT dated_on,valid FROM ({dated}) attached
                    UNION ALL
                    SELECT record.evidence_on,TRUE FROM ({records}) record WHERE NOT period.scheduled
                ) dated
            ) evidence
            CROSS JOIN LATERAL ({own_tests}) own
        ) freshness ON TRUE",
        day = on.day,
    )
}
