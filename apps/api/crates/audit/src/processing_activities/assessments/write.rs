use super::*;
use crate::control_register::policies::CONTENT_MAX;
use crate::processing_activities::approvals::{self, ApprovalKind};

fn required(value: &Option<String>) -> Result<&str, AppError> {
    value
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(invalid)
}

impl AssessmentFields {
    /// In review with a named approver: the version waits for that person.
    fn waits(&self) -> bool {
        self.status == Workflow::InReview && self.approver_id.is_some()
    }

    fn normalize_and_validate(&mut self, kind: Kind) -> Result<(), AppError> {
        let signed = self.status == Workflow::Approved;
        // What waits for its approver must be complete: they approve it as it is.
        let complete = signed || self.waits();
        let limit = if kind == Kind::Transfer {
            TEXT_MAX
        } else {
            CONTENT_MAX
        };
        self.description = text(&self.description, limit)?;
        for value in [
            &mut self.purposes,
            &mut self.necessity,
            &mut self.measures,
            &mut self.dpo_advice,
            &mut self.subject_views,
            &mut self.residual_risk,
            &mut self.exporter,
            &mut self.importer,
            &mut self.categories,
            &mut self.law,
            &mut self.technical,
            &mut self.contractual,
            &mut self.organisational,
            &mut self.conclusion,
        ]
        .into_iter()
        .flatten()
        {
            *value = text(value, limit)?;
        }
        let today = Utc::now().date_naive();
        if complete {
            required(&self.approver_id)?;
            required(&self.residual_risk)?;
            if self.review_date.is_none()
                || self.approval_date.unwrap_or(today) > today
                || self.approval_date.or(Some(today)) > self.review_date
            {
                return Err(invalid());
            }
        }
        if signed != self.approval_date.is_some() || (!signed && self.single_operator) {
            return Err(invalid());
        }
        match kind {
            Kind::Dpia => {
                if self.harms.len() > 100
                    || self.outcome.as_deref().is_some_and(|o| {
                        !matches!(
                            o,
                            "approved"
                                | "approved_with_measures"
                                | "consult_authority"
                                | "rejected"
                        )
                    })
                    || [
                        &self.destination,
                        &self.mechanism,
                        &self.importer,
                        &self.exporter,
                        &self.categories,
                        &self.law,
                        &self.technical,
                        &self.contractual,
                        &self.organisational,
                        &self.conclusion,
                    ]
                    .iter()
                    .any(|v| v.is_some())
                {
                    return Err(invalid());
                }
                for harm in &mut self.harms {
                    harm.harm = text(&harm.harm, TEXT_MAX)?;
                    harm.measures = text(&harm.measures, TEXT_MAX)?;
                }
                if complete {
                    required(&self.purposes)?;
                    required(&self.necessity)?;
                    required(&self.measures)?;
                    required(&self.outcome)?;
                    if self.harms.is_empty() || self.prior_consultation.is_none() {
                        return Err(invalid());
                    }
                }
            }
            Kind::Transfer => {
                if !self.harms.is_empty()
                    || !self.risk_ids.is_empty()
                    || self.prior_consultation.is_some()
                    || self.purposes.is_some()
                    || self.necessity.is_some()
                    || self.dpo_advice.is_some()
                    || self.subject_views.is_some()
                    || self
                        .outcome
                        .as_deref()
                        .is_some_and(|o| !matches!(o, "proceed" | "suspend"))
                    || !matches!(
                        required(&self.mechanism)?,
                        "adequacy" | "scc" | "bcr" | "derogation"
                    )
                    || !crate::vendors::transfers::DESTINATIONS
                        .split_ascii_whitespace()
                        .any(|d| Some(d) == self.destination.as_deref())
                {
                    return Err(invalid());
                }
                if complete {
                    for v in [
                        &self.exporter,
                        &self.importer,
                        &self.categories,
                        &self.law,
                        &self.measures,
                        &self.conclusion,
                        &self.outcome,
                    ] {
                        required(v)?;
                    }
                }
            }
        }
        Ok(())
    }
}

pub(super) async fn append(
    db: &mut PgConnection,
    m: &Member,
    mut input: SaveAssessment,
) -> Result<i64, AppError> {
    input.fields.normalize_and_validate(input.kind)?;
    let f = &input.fields;
    let w = &m.workspace_id;
    let ids = normalize_ids(&input.activity_ids)?;
    let primary = positive_id(input.activity_ids.first().ok_or_else(invalid)?)?;
    let previous = input.previous_id.as_deref().map(positive_id).transpose()?;
    let digest = payload_digest(&input)?;
    for id in &ids {
        store::lock_activity(db, w, *id, true).await?;
    }
    let vendor = input.vendor_id.as_deref().map(positive_id).transpose()?;
    if let Some(v) = vendor {
        sqlx::query_scalar::<_, bool>(
            "SELECT true FROM vendors WHERE workspace_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(w)
        .bind(v)
        .fetch_optional(&mut *db)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    }
    let lookup = match (input.kind, vendor) {
        (Kind::Dpia, None) => {
            "SELECT id,request_digest FROM processing_activity_dpias WHERE workspace_id=$1 AND
              activity_id=$2 AND recorded_by_member_id=$3 AND request_id=$4"
        }
        (Kind::Transfer, Some(_)) if ids.len() == 1 => {
            "SELECT id,request_digest FROM vendor_transfer_assessments WHERE workspace_id=$1 AND
              vendor_id=$2 AND recorded_by_member_id=$3 AND request_id=$4"
        }
        _ => return Err(invalid()),
    };
    if let Some((id, stored)) = sqlx::query_as::<_, (i64, Vec<u8>)>(lookup)
        .bind(w)
        .bind(vendor.unwrap_or(primary))
        .bind(&m.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *db)
        .await
        .map_err(errors::database_unavailable)?
    {
        return if stored == digest {
            Ok(id)
        } else {
            Err(conflict(ErrorCode::RequestIdReused))
        };
    }
    if let Some(prev) = previous {
        let stale = sqlx::query_scalar::<_,bool>(
            "SELECT superseded FROM privacy_assessment_versions WHERE workspace_id=$1 AND kind=$2 AND
              id=$3 AND COALESCE(vendor_id,activity_id)=$4",
        )
        .bind(w)
        .bind(input.kind.name())
        .bind(prev)
        .bind(vendor.unwrap_or(primary))
        .fetch_optional(&mut *db)
        .await.map_err(errors::database_unavailable)?.ok_or_else(not_found)?;
        if stale {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
    }
    let controls = normalize_ids(
        &f.harms
            .iter()
            .flat_map(|h| h.control_ids.clone())
            .collect::<Vec<_>>(),
    )?;
    store::require_linked_records(db, w, &f.owner_id, &[], &controls, &[]).await?;
    let risks = normalize_ids(
        &f.risk_ids
            .iter()
            .cloned()
            .chain(f.harms.iter().flat_map(|h| h.risk_ids.clone()))
            .collect::<Vec<_>>(),
    )?;
    store::require_risks(db, w, &risks).await?;
    let signed = f.status == Workflow::Approved;
    let waits = f.waits();
    if let Some(a) = &f.approver_id {
        if waits {
            approvals::require_other_approver(db, m, a).await?;
        } else {
            access::require_admitted_member(db, w, a, &DPIA_APPROVERS).await?;
        }
        // Only a sole approver signs here. Everybody else names a person who approves it themselves.
        if signed
            && (!f.single_operator
                || a != &m.member_id
                || store::has_other_active_dpia_approver(db, w, &m.member_id).await?)
        {
            return Err(forbidden(ErrorCode::IndependentApproverRequired));
        }
    }
    let decision = if signed { f.outcome.as_deref() } else { None };
    if let Some(v) = vendor {
        let revision = sqlx::query_scalar::<_,i32>(
            "SELECT revision FROM vendor_current WHERE workspace_id=$1 AND vendor_id=$2 AND status <>
              'ended'",
        )
        .bind(w)
        .bind(v)
        .fetch_optional(&mut *db)
        .await.map_err(errors::database_unavailable)?;
        if revision.is_none() || revision != input.vendor_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let id = sqlx::query_scalar(
            "INSERT INTO vendor_transfer_assessments
            (workspace_id,vendor_id,vendor_revision,activity_id,previous_id,destination,description,
              mechanism,risks,safeguards,residual_risk,decision,recorded_by_member_id,request_id,
              request_digest,assessment,awaiting_approval)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id",
        )
        .bind(w)
        .bind(v)
        .bind(revision)
        .bind(primary)
        .bind(previous)
        .bind(&f.destination)
        .bind(&f.description)
        .bind(&f.mechanism)
        .bind(&f.law)
        .bind(&f.measures)
        .bind(&f.residual_risk)
        .bind(decision)
        .bind(&m.member_id)
        .bind(&input.request_id)
        .bind(digest.as_slice())
        .bind(sqlx::types::Json(f))
        .bind(waits)
        .fetch_one(&mut *db)
        .await
        .map_err(errors::database_input)?;
        if let Some(approver) = f.approver_id.as_deref().filter(|_| waits) {
            approvals::ask(db, m, ApprovalKind::Transfer, id, v, approver).await?;
        }
        return Ok(id);
    }
    let current = sqlx::query_as::<_, (i64, i32)>(
        "SELECT id, version FROM processing_activity_dpias
         WHERE workspace_id=$1 AND activity_id=$2 ORDER BY version DESC LIMIT 1",
    )
    .bind(w)
    .bind(primary)
    .fetch_optional(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    if current.is_some() && previous.is_none() {
        return Err(conflict(ErrorCode::DpiaAlreadyExists));
    }
    if current.map(|r| r.0) != previous {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let version = current
        .map_or(0, |r| r.1)
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    let screening = store::latest_required_screening(db, w, primary).await?;
    if (signed || waits) && screening.is_none() {
        return Err(conflict(ErrorCode::DpiaNotRequired));
    }
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO processing_activity_dpias
        (workspace_id,activity_id,version,screening_id,description,necessity_and_proportionality,
          measures,dpo_advice,decision,approver_member_id,single_operator,recorded_by_member_id,
          request_id,request_digest,residual_risk,assessment,awaiting_approval,decided_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::text::dpia_decision,$10,$11,$12,$13,$14,$15,$16,
          $17,$18::date::timestamp AT TIME ZONE 'UTC') RETURNING id",
    )
    .bind(w)
    .bind(primary)
    .bind(version)
    .bind(screening)
    .bind(&f.description)
    .bind(&f.necessity)
    .bind(&f.measures)
    .bind(&f.dpo_advice)
    .bind(decision)
    .bind(if signed {
        f.approver_id.as_deref()
    } else {
        None
    })
    .bind(f.single_operator)
    .bind(&m.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .bind(&f.residual_risk)
    .bind(sqlx::types::Json(f))
    .bind(waits)
    .bind(f.approval_date)
    .fetch_one(&mut *db)
    .await
    .map_err(errors::database_input)?;
    sqlx::query("INSERT INTO processing_activity_dpia_risks SELECT $1,$2,unnest($3::bigint[])")
        .bind(w)
        .bind(id)
        .bind(risks)
        .execute(&mut *db)
        .await
        .map_err(errors::database_input)?;
    sqlx::query(
        "INSERT INTO dpia_additional_activities SELECT $1,$2,unnest(array_remove($3::bigint[],$4))",
    )
    .bind(w)
    .bind(id)
    .bind(ids)
    .bind(primary)
    .execute(&mut *db)
    .await
    .map_err(errors::database_input)?;
    if signed {
        store::record_event(
            db,
            w,
            &m.member_id,
            "processing_dpia_recorded",
            None,
            Some(&primary.to_string()),
        )
        .await?;
    }
    if let Some(approver) = f.approver_id.as_deref().filter(|_| waits) {
        approvals::ask(db, m, ApprovalKind::Dpia, id, primary, approver).await?;
    }
    Ok(id)
}
