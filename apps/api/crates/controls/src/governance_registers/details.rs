use super::*;
use chrono::{Datelike, NaiveDate};

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernanceDetails {
    pub(super) status: String,
    last_reviewed: Option<NaiveDate>,
    next_review: Option<NaiveDate>,
    obligation_kind: Option<String>,
    source_url: Option<String>,
    owed_to: Option<String>,
    exclusion_reason: Option<String>,
    organisation_role: Option<String>,
    model: Option<String>,
    personal_data: Option<bool>,
    affected_people: Option<String>,
    risk_reason: Option<String>,
    oversight: Option<String>,
    /// How badly a stopped process hurts: critical, high, medium or low. Processes only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    impact_level: Option<String>,
    /// What happens when the process stops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    impact: Option<String>,
    /// The longest the process may be down before the harm is unacceptable, in minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tolerable_minutes: Option<i32>,
    /// Recovery time objective (RTO), in minutes; never longer than the tolerable downtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_time_minutes: Option<i32>,
    /// Recovery point objective (RPO): how much data may be lost, in minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_point_minutes: Option<i32>,
    /// How the work goes on until the process is back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workaround: Option<String>,
}

#[derive(Default, Deserialize, Serialize, ToSchema)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernanceTargets {
    // The original linkedIds still holds controls for obligations, risks for AI systems and assets for processes.
    pub(super) controls: Vec<String>,
    pub(super) risks: Vec<String>,
    pub(super) policies: Vec<String>,
    pub(super) vendors: Vec<String>,
    pub(super) activities: Vec<String>,
}

#[derive(Default, Deserialize, Serialize, ToSchema)]
#[serde(default)]
pub struct GovernanceRelations {
    controls: Vec<GovernanceLink>,
    risks: Vec<GovernanceLink>,
    policies: Vec<GovernanceLink>,
    vendors: Vec<GovernanceLink>,
    activities: Vec<GovernanceLink>,
}

pub(super) fn valid_status(kind: GovernanceKind, status: &str) -> bool {
    match kind {
        GovernanceKind::Obligation => matches!(status, "active" | "not_applicable" | "retired"),
        GovernanceKind::AiSystem => {
            matches!(status, "planned" | "in_development" | "in_use" | "retired")
        }
        GovernanceKind::Process => matches!(status, "active" | "retired"),
    }
}

impl GovernanceDetails {
    pub(super) fn validate(
        &self,
        kind: GovernanceKind,
        category: Option<&str>,
        previous_category: Option<&str>,
        targets: &GovernanceTargets,
    ) -> Result<(), AppError> {
        let ai = kind == GovernanceKind::AiSystem;
        let process = kind == GovernanceKind::Process;
        if !valid_status(kind, &self.status)
            || (self.status != "retired" && self.next_review.is_none())
            || self.last_reviewed.is_some_and(|last| {
                last > Utc::now().date_naive() || self.next_review.is_some_and(|next| next <= last)
            })
            || self
                .next_review
                .is_some_and(|date| self.status == "retired" || !(1..=9999).contains(&date.year()))
            || self
                .last_reviewed
                .is_some_and(|date| !(1..=9999).contains(&date.year()))
        {
            return Err(invalid());
        }
        for (value, required, max) in [
            (
                &self.owed_to,
                kind == GovernanceKind::Obligation,
                limits::TITLE_MAX,
            ),
            (
                &self.exclusion_reason,
                self.status == "not_applicable",
                limits::TEXT_MAX,
            ),
            (&self.model, ai, limits::TITLE_MAX),
            (&self.affected_people, ai, limits::TEXT_MAX),
            (&self.oversight, ai, limits::TEXT_MAX),
            (&self.risk_reason, ai, limits::TEXT_MAX),
            (&self.impact, process, limits::TEXT_MAX),
        ] {
            if required != value.is_some() {
                return Err(invalid());
            }
            if let Some(s) = value {
                text(s, max)?;
            }
        }
        match kind {
            GovernanceKind::Obligation => self.validate_obligation(targets)?,
            GovernanceKind::AiSystem => {
                self.validate_ai_system(category, previous_category, targets)?;
            }
            GovernanceKind::Process => return self.validate_process(targets),
        }
        if self.impact_level.is_some()
            || self.tolerable_minutes.is_some()
            || self.recovery_time_minutes.is_some()
            || self.recovery_point_minutes.is_some()
            || self.workaround.is_some()
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn validate_process(&self, targets: &GovernanceTargets) -> Result<(), AppError> {
        let tolerable = self
            .tolerable_minutes
            .filter(|minutes| (1..=limits::RECOVERY_MINUTES_MAX).contains(minutes))
            .ok_or_else(invalid)?;
        if !matches!(
            self.impact_level.as_deref(),
            Some("critical" | "high" | "medium" | "low")
        ) || self
            .recovery_time_minutes
            .is_some_and(|minutes| !(0..=tolerable).contains(&minutes))
            || self
                .recovery_point_minutes
                .is_some_and(|minutes| !(0..=limits::RECOVERY_MINUTES_MAX).contains(&minutes))
            || self.obligation_kind.is_some()
            || self.source_url.is_some()
            || self.organisation_role.is_some()
            || self.personal_data.is_some()
            || !targets.controls.is_empty()
            || !targets.policies.is_empty()
            || !targets.activities.is_empty()
        {
            return Err(invalid());
        }
        if let Some(value) = &self.workaround {
            text(value, limits::TEXT_MAX)?;
        }
        Ok(())
    }

    fn validate_ai_system(
        &self,
        category: Option<&str>,
        previous_category: Option<&str>,
        targets: &GovernanceTargets,
    ) -> Result<(), AppError> {
        let on_scale = matches!(
            category,
            Some("unacceptable" | "high" | "limited" | "minimal" | "not_assessed")
        );
        if (!on_scale && category != previous_category)
            || !matches!(
                self.organisation_role.as_deref(),
                Some("provider" | "deployer" | "both")
            )
            || self.personal_data.is_none()
            || self.obligation_kind.is_some()
            || self.source_url.is_some()
            || !targets.policies.is_empty()
            || !targets.risks.is_empty()
            || targets.vendors.len() > 1
            || (self.personal_data != Some(true) && !targets.activities.is_empty())
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn validate_obligation(&self, targets: &GovernanceTargets) -> Result<(), AppError> {
        if !matches!(
            self.obligation_kind.as_deref(),
            Some("legal" | "regulatory" | "contractual" | "other")
        ) || self.organisation_role.is_some()
            || self.personal_data.is_some()
            || !targets.controls.is_empty()
            || !targets.activities.is_empty()
            || (!targets.vendors.is_empty()
                && self.obligation_kind.as_deref() != Some("contractual"))
        {
            return Err(invalid());
        }
        if let Some(value) = &self.source_url {
            let url = url::Url::parse(value).map_err(|_| invalid())?;
            if value.len() > 2000
                || !matches!(url.scheme(), "https" | "http")
                || !url.has_host()
                || !url.username().is_empty()
                || url.password().is_some()
                || value.chars().any(char::is_whitespace)
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

pub(super) enum Target {
    Control,
    Risk,
    Policy,
    Vendor,
    Activity,
    Asset,
}
impl Target {
    pub(super) async fn resolve(
        self,
        db: &mut PgConnection,
        workspace: &str,
        raw: &[String],
    ) -> Result<Vec<GovernanceLink>, AppError> {
        if raw.is_empty() {
            return Ok(vec![]);
        }
        if raw.len() > PAGE_SIZE {
            return Err(invalid());
        }
        let mut ids = raw
            .iter()
            .map(|id| positive_id(id))
            .collect::<Result<Vec<_>, _>>()?;
        ids.sort_unstable();
        ids.dedup();
        let sql = match self {
            Self::Control => format!(
                "SELECT c.id::text AS id, c.definition->>'title' AS title
                 FROM ({}) c WHERE c.id = ANY($2) ORDER BY c.id",
                current_control_definitions_including_retired()
            ),
            Self::Risk => "SELECT DISTINCT ON (risk_id) risk_id::text AS id, title
                FROM program_risk_snapshots WHERE workspace_id = $1 AND risk_id = ANY($2)
                ORDER BY risk_id, revision DESC"
                .to_owned(),
            Self::Policy => "SELECT DISTINCT ON (policy_id) policy_id::text AS id, title
                FROM program_policy_revisions WHERE workspace_id = $1 AND policy_id = ANY($2)
                ORDER BY policy_id, revision DESC"
                .to_owned(),
            Self::Vendor => "SELECT DISTINCT ON (vendor_id) vendor_id::text AS id, name AS title
                FROM vendor_revisions WHERE workspace_id = $1 AND vendor_id = ANY($2)
                ORDER BY vendor_id, revision DESC"
                .to_owned(),
            Self::Activity => {
                "SELECT DISTINCT ON (activity_id) activity_id::text AS id, name AS title
                FROM processing_activity_revisions WHERE workspace_id = $1 AND activity_id = ANY($2)
                ORDER BY activity_id, revision DESC"
                    .to_owned()
            }
            // An asset's name may be longer than a link's title.
            Self::Asset => format!(
                "SELECT id::text AS id, left(name, {}) AS title
                 FROM assets WHERE workspace_id = $1 AND id = ANY($2) ORDER BY id",
                limits::TITLE_MAX
            ),
        };
        let links = sqlx::query_as::<_, GovernanceLink>(sqlx::AssertSqlSafe(sql))
            .bind(workspace)
            .bind(&ids)
            .fetch_all(db)
            .await
            .map_err(database_unavailable)?;
        if links.len() != ids.len() {
            return Err(not_found());
        }
        Ok(links)
    }
}
impl GovernanceTargets {
    pub(super) async fn resolve(
        &self,
        db: &mut PgConnection,
        workspace: &str,
    ) -> Result<GovernanceRelations, AppError> {
        Ok(GovernanceRelations {
            controls: Target::Control
                .resolve(db, workspace, &self.controls)
                .await?,
            risks: Target::Risk.resolve(db, workspace, &self.risks).await?,
            policies: Target::Policy
                .resolve(db, workspace, &self.policies)
                .await?,
            vendors: Target::Vendor.resolve(db, workspace, &self.vendors).await?,
            activities: Target::Activity
                .resolve(db, workspace, &self.activities)
                .await?,
        })
    }
}
