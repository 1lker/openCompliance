use std::collections::BTreeMap;

use sqlx::{PgConnection, Postgres, Transaction};

use super::super::{Source, WorkAction, WorkKind};
use crate::{
    AppError, AppState,
    access::Member,
    config::DueSoonWindow,
    connector_coverage::{
        ConnectorState,
        routes::{Configs, connector_states},
    },
    control_register::{
        CONTROL_OWNERS, TODAY_UTC, current_control_definitions,
        evidence_items::latest_covering_evidence_on_sql,
    },
    errors,
    framework_packs::{
        Origin,
        catalogue::{self, PolicyNeed},
    },
    route_guard::{ADMINISTER, MANAGE_PROGRAM, OWN_CONTROLS},
    setup_checklist::{
        self, ActivePack, Counted, JudgedPack, RESPONSIBILITIES, SCOPE_KINDS, StepKey,
    },
};

/// SQL predicate: the framework pack aliased `p` is active in its workspace.
const PACK_ACTIVE: &str = "COALESCE((SELECT a.active FROM framework_pack_activations a
    WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
    ORDER BY a.id DESC LIMIT 1), false)";

/// Active required evidence items that are missing or stale on applicable controls mapped to an
/// active framework, assigned to the control's owner.
pub(super) const EVIDENCE: Source = Source {
    kind: WorkKind::SetupEvidence,
    action: WorkAction::CollectEvidence,
    asks: OWN_CONTROLS,
    grouped: false,
    items: evidence_items,
    everyone_items: Some(everyone_evidence_items),
    no_owner_items: Some(no_owner_evidence_items),
};

/// Required policies of active shipped frameworks whose adopted carrier control has no current
/// linked policy in force, assigned to the carrier control's owner when that owner manages the
/// program, or to program management otherwise.
pub(super) const POLICIES: Source = Source {
    kind: WorkKind::SetupPolicy,
    action: WorkAction::PublishPolicy,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: policy_items,
    everyone_items: Some(everyone_policy_items),
    no_owner_items: Some(no_owner_policy_items),
};

/// Workspace-level open program setup steps derived from the setup checklist rules (`id <>
/// 'connectors_working'`).
pub(super) const PROGRAM_STEPS: Source = Source {
    kind: WorkKind::SetupStep,
    action: WorkAction::CompleteSetup,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: program_step_items,
    everyone_items: Some(program_step_items),
    no_owner_items: None,
};

/// Workspace-level connector setup step (`id = 'connectors_working'`), admitted strictly to
/// workspace administrators.
pub(super) const CONNECTOR_STEP: Source = Source {
    kind: WorkKind::SetupStep,
    action: WorkAction::CompleteSetup,
    asks: ADMINISTER,
    grouped: false,
    items: connector_step_items,
    everyone_items: Some(connector_step_items),
    no_owner_items: None,
};

/// Precomputed setup rows and required policy entries bound into `queue_sql` as `$13..$19`.
#[derive(Default)]
pub(in crate::my_work) struct Inputs {
    pub(in crate::my_work) step_ids: Vec<String>,
    pub(in crate::my_work) step_titles: Vec<String>,
    pub(in crate::my_work) step_details: Vec<String>,
    pub(in crate::my_work) step_parent_ids: Vec<Option<String>>,
    pub(in crate::my_work) policy_entries: Vec<String>,
    pub(in crate::my_work) policy_titles: Vec<String>,
    pub(in crate::my_work) policy_unconditional: Vec<bool>,
}

impl Inputs {
    fn push_step(&mut self, step: OpenStep) {
        self.step_ids.push(step.key.as_str().to_owned());
        self.step_titles.push(step.title);
        self.step_details.push(step.detail);
        self.step_parent_ids.push(step.parent_id);
    }
}

struct OpenStep {
    key: StepKey,
    parent_id: Option<String>,
    title: String,
    detail: String,
}

struct RequiredPolicies {
    entries: Vec<String>,
    titles: Vec<String>,
    unconditional: Vec<bool>,
}

fn evidence_items_where(owner_clause: &str) -> String {
    let may_own = CONTROL_OWNERS.member_sql("owner");
    format!(
        "SELECT i.id::text AS id,
                c.id::text AS parent_id,
                c.revision AS revision,
                NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,
                latest.definition->>'name' AS title,
                c.definition->>'title'
                    || COALESCE(' · ' || NULLIF(latest.definition->>'providingRole', ''), '')
                    AS detail,
                NULL::date AS due_on,
                NULL::date AS waiting_since,
                c.definition->>'ownerMemberId' AS owner_member_id,
                EXISTS (
                    SELECT 1 FROM workspace_members owner
                    WHERE owner.workspace_id = $1
                      AND owner.member_id = c.definition->>'ownerMemberId'
                      AND {may_own}
                ) AS owner_active,
                FALSE AS can_move_due_date
         FROM ({controls}) c
         JOIN control_evidence_items i
           ON (i.workspace_id, i.control_id) = ($1, c.id)
         CROSS JOIN LATERAL (
             SELECT r.definition, r.status
             FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest
         CROSS JOIN LATERAL (
             SELECT {latest_on} AS latest_on
         ) doc
         WHERE c.definition->>'applicability' = 'applicable'{owner_clause}
           AND latest.status = 'active'
           AND latest.definition->>'need' = 'required'
           AND EXISTS (
               SELECT 1
               FROM framework_requirement_mappings m
               JOIN framework_pack_requirements r
                 ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
               JOIN framework_packs p
                 ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
               WHERE (m.workspace_id, m.control_id) = ($1, c.id)
                 AND m.unmapped_at IS NULL
                 AND {PACK_ACTIVE}
           )
           AND (
               doc.latest_on IS NULL
               OR (
                   latest.definition->>'cadence' = 'periodic'
                   AND latest.definition->>'interval'
                       IN ('monthly', 'quarterly', 'half_yearly', 'yearly')
                   AND (doc.latest_on + make_interval(months => CASE latest.definition->>'interval'
                       WHEN 'monthly' THEN 1
                       WHEN 'quarterly' THEN 3
                       WHEN 'half_yearly' THEN 6
                       WHEN 'yearly' THEN 12
                   END))::date < {TODAY_UTC}
               )
           )",
        controls = current_control_definitions(),
        latest_on = latest_covering_evidence_on_sql("i", "latest.definition", "c.revision", None),
    )
}

fn evidence_items() -> String {
    evidence_items_where("\n           AND c.definition->>'ownerMemberId' = $2")
}

fn everyone_evidence_items() -> String {
    evidence_items_where("")
}

fn no_owner_evidence_items() -> String {
    let may_own = CONTROL_OWNERS.member_sql("owner");
    evidence_items_where(&format!(
        "\n           AND NOT EXISTS (
               SELECT 1 FROM workspace_members owner
               WHERE owner.workspace_id = $1
                 AND owner.member_id = c.definition->>'ownerMemberId'
                 AND {may_own}
           )"
    ))
}

fn policy_items_where(owner_clause: &str) -> String {
    let may_own = CONTROL_OWNERS.member_sql("owner");
    format!(
        "SELECT c.id::text AS id,
                c.id::text AS parent_id,
                c.revision AS revision,
                NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,
                req.policy_title AS title,
                c.definition->>'title' AS detail,
                NULL::date AS due_on,
                NULL::date AS waiting_since,
                c.definition->>'ownerMemberId' AS owner_member_id,
                EXISTS (
                    SELECT 1 FROM workspace_members owner
                    WHERE owner.workspace_id = $1
                      AND owner.member_id = c.definition->>'ownerMemberId'
                      AND {may_own}
                ) AS owner_active,
                FALSE AS can_move_due_date
         FROM unnest($16::text[], $17::text[], $18::boolean[])
           AS req(entry_id, policy_title, unconditional)
         JOIN control_adoption_entries entry
           ON entry.workspace_id = $1
          AND entry.library_entry_id = req.entry_id
         JOIN ({controls}) c
           ON c.id = entry.control_id
         WHERE (c.definition->>'applicability' IS DISTINCT FROM 'excluded' OR req.unconditional)
           AND NOT EXISTS (
               SELECT 1
               FROM program_policy_control_links l
               JOIN program_policies p
                 ON (p.workspace_id, p.id) = (l.workspace_id, l.policy_id)
               JOIN program_policy_revision_lifecycle lc
                 ON (lc.workspace_id, lc.policy_id) = (p.workspace_id, p.id)
               WHERE (l.workspace_id, l.control_id) = ($1, c.id)
                 AND l.unlinked_at IS NULL
                 AND p.retired_at IS NULL
                 AND lc.state = 'in_force'
           ){owner_clause}",
        controls = current_control_definitions(),
    )
}

fn policy_items() -> String {
    let manage_program_owner = MANAGE_PROGRAM.member_sql("owner");
    policy_items_where(&format!(
        "\n           AND (
               c.definition->>'ownerMemberId' = $2
               OR NOT EXISTS (
                   SELECT 1 FROM workspace_members owner
                   WHERE owner.workspace_id = $1
                     AND owner.member_id = c.definition->>'ownerMemberId'
                     AND {manage_program_owner}
               )
           )"
    ))
}

fn everyone_policy_items() -> String {
    policy_items_where("")
}

fn no_owner_policy_items() -> String {
    let may_own = CONTROL_OWNERS.member_sql("owner");
    policy_items_where(&format!(
        "\n           AND NOT EXISTS (
               SELECT 1 FROM workspace_members owner
               WHERE owner.workspace_id = $1
                 AND owner.member_id = c.definition->>'ownerMemberId'
                 AND {may_own}
           )"
    ))
}

fn step_items(predicate: &str) -> String {
    format!(
        "SELECT s.id AS id,
                s.parent_id AS parent_id,
                NULL::int AS revision,
                NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,
                s.title AS title,
                s.detail AS detail,
                NULL::date AS due_on,
                NULL::date AS waiting_since,
                NULL::text AS owner_member_id,
                NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM unnest($13::text[], $14::text[], $15::text[], $19::text[])
           AS s(id, title, detail, parent_id)
         WHERE {predicate}"
    )
}

fn program_step_items() -> String {
    step_items("s.id <> 'connectors_working'")
}

fn connector_step_items() -> String {
    step_items("s.id = 'connectors_working'")
}

/// Loads only the setup inputs the member's capabilities can surface. Members who hold neither
/// `MANAGE_PROGRAM` nor `ADMINISTER` pay zero queries.
pub(in crate::my_work) async fn load(
    state: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    window: Option<DueSoonWindow>,
    configs: Configs,
) -> Result<Inputs, AppError> {
    let mut inputs = Inputs::default();
    if MANAGE_PROGRAM.admits(member) {
        program_steps_and_policies(tx, member, window, &mut inputs).await?;
    }
    if ADMINISTER.admits(member) {
        connector_step(state, tx, member, configs, &mut inputs).await?;
    }
    Ok(inputs)
}

async fn program_steps_and_policies(
    connection: &mut PgConnection,
    member: &Member,
    window: Option<DueSoonWindow>,
    inputs: &mut Inputs,
) -> Result<(), AppError> {
    let counted = setup_checklist::count_records(connection, member, window).await?;
    let policies = collect_required_policies(&counted.packs);
    inputs.policy_entries = policies.entries;
    inputs.policy_titles = policies.titles;
    inputs.policy_unconditional = policies.unconditional;

    let policies_open = counted.active_packs > 0
        && counted
            .packs
            .iter()
            .any(|entry| entry.policies.1 == 0 || entry.policies.0 < entry.policies.1);
    let has_workspace_setup_policy = if policies_open && !inputs.policy_entries.is_empty() {
        workspace_has_setup_policy(
            connection,
            &member.workspace_id,
            &inputs.policy_entries,
            &inputs.policy_unconditional,
        )
        .await?
    } else {
        false
    };

    let has_in_force_policy = if counted.assigned == 0 {
        counted.packs.iter().any(|entry| entry.policies.0 > 0)
            || workspace_has_in_force_policy(connection, &member.workspace_id).await?
    } else {
        false
    };

    for step in derive_program_steps(&counted, has_workspace_setup_policy, has_in_force_policy) {
        inputs.push_step(step);
    }
    Ok(())
}

async fn connector_step(
    state: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    configs: Configs,
    inputs: &mut Inputs,
) -> Result<(), AppError> {
    let states: Vec<ConnectorState> = connector_states(state, tx, member, configs)
        .await?
        .into_iter()
        .map(|(_, state)| state)
        .collect();
    if let Some(step) = derive_connector_step(&states) {
        inputs.push_step(step);
    }
    Ok(())
}

fn collect_required_policies(packs: &[JudgedPack]) -> RequiredPolicies {
    let mut listed: BTreeMap<&'static str, (&'static str, bool)> = BTreeMap::new();
    for entry in packs {
        if entry.pack.origin != Origin::Shipped {
            continue;
        }
        for item in catalogue::required_policies(&entry.pack.framework, &entry.pack.edition) {
            let unconditional = item.need != PolicyNeed::RequiredWhenApplicable;
            listed
                .entry(item.starter_control.as_str())
                .and_modify(|(_, existing)| *existing |= unconditional)
                .or_insert((item.title.as_str(), unconditional));
        }
    }
    let mut policies = RequiredPolicies {
        entries: Vec::with_capacity(listed.len()),
        titles: Vec::with_capacity(listed.len()),
        unconditional: Vec::with_capacity(listed.len()),
    };
    for (entry_id, (title, unconditional)) in listed {
        policies.entries.push(entry_id.to_owned());
        policies.titles.push(title.to_owned());
        policies.unconditional.push(unconditional);
    }
    policies
}

async fn workspace_has_setup_policy(
    connection: &mut PgConnection,
    workspace: &str,
    entries: &[String],
    unconditional: &[bool],
) -> Result<bool, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (
             SELECT 1
             FROM unnest($2::text[], $3::boolean[]) AS req(entry_id, unconditional)
             JOIN control_adoption_entries entry
               ON entry.workspace_id = $1
              AND entry.library_entry_id = req.entry_id
             JOIN ({controls}) c
               ON c.id = entry.control_id
             WHERE (c.definition->>'applicability' IS DISTINCT FROM 'excluded' OR req.unconditional)
               AND NOT EXISTS (
                   SELECT 1
                   FROM program_policy_control_links l
                   JOIN program_policies p
                     ON (p.workspace_id, p.id) = (l.workspace_id, l.policy_id)
                   JOIN program_policy_revision_lifecycle lc
                     ON (lc.workspace_id, lc.policy_id) = (p.workspace_id, p.id)
                   WHERE (l.workspace_id, l.control_id) = ($1, c.id)
                     AND l.unlinked_at IS NULL
                     AND p.retired_at IS NULL
                     AND lc.state = 'in_force'
               )
         )",
        controls = current_control_definitions(),
    )))
    .bind(workspace)
    .bind(entries)
    .bind(unconditional)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn workspace_has_in_force_policy(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM program_policy_revision_lifecycle lc
             JOIN program_policies p
               ON (p.workspace_id, p.id) = (lc.workspace_id, lc.policy_id)
             WHERE lc.workspace_id = $1
               AND p.retired_at IS NULL
               AND lc.state = 'in_force'
         )",
    )
    .bind(workspace)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

fn origin_str(origin: Origin) -> &'static str {
    match origin {
        Origin::Shipped => "shipped",
        Origin::Custom => "custom",
    }
}

fn pack_key(pack: &ActivePack) -> String {
    format!(
        "{}/{}/{}",
        origin_str(pack.origin),
        pack.framework,
        pack.edition
    )
}

fn derive_program_steps(
    counted: &Counted,
    has_workspace_setup_policy: bool,
    has_in_force_policy: bool,
) -> Vec<OpenStep> {
    let mut steps = Vec::new();
    if counted.active_packs == 0 {
        steps.push(OpenStep {
            key: StepKey::FrameworksActive,
            parent_id: None,
            title: "Activate a framework".to_owned(),
            detail: format!("0 of {} frameworks active", counted.available_packs),
        });
    }
    if counted.scope_kinds < SCOPE_KINDS {
        steps.push(OpenStep {
            key: StepKey::ScopeRecorded,
            parent_id: None,
            title: "Record program scope".to_owned(),
            detail: format!(
                "{} of {SCOPE_KINDS} scope kinds recorded",
                counted.scope_kinds
            ),
        });
    }
    if counted.controls > 0 && counted.in_statement < counted.controls {
        steps.push(OpenStep {
            key: StepKey::ApplicabilityRecorded,
            parent_id: None,
            title: "Record statement of applicability".to_owned(),
            detail: format!(
                "{} of {} controls in latest statement",
                counted.in_statement, counted.controls
            ),
        });
    }
    if counted.active_packs > 0 {
        let open_mapping: Vec<&ActivePack> = counted
            .packs
            .iter()
            .map(|entry| &entry.pack)
            .filter(|pack| pack.requirements == 0 || pack.mapped < pack.requirements)
            .collect();
        if !open_mapping.is_empty() {
            let starter = counted.controls == 0
                && open_mapping
                    .iter()
                    .any(|pack| pack.origin == Origin::Shipped);
            let parent_id = if starter {
                Some("starter".to_owned())
            } else if open_mapping.len() == 1 {
                Some(pack_key(open_mapping[0]))
            } else {
                None
            };
            let title = if starter {
                "Add starter controls"
            } else {
                "Map controls to requirements"
            };
            let detail = if counted.packs.len() == 1 {
                let pack = &counted.packs[0].pack;
                format!(
                    "{} of {} requirements mapped",
                    pack.mapped, pack.requirements
                )
            } else {
                let done = counted.packs.len() - open_mapping.len();
                format!("{done} of {} frameworks mapped", counted.packs.len())
            };
            steps.push(OpenStep {
                key: StepKey::RequirementsMapped,
                parent_id,
                title: title.to_owned(),
                detail,
            });
        }
    }
    if counted.responsibilities_held < RESPONSIBILITIES {
        steps.push(OpenStep {
            key: StepKey::ResponsibilitiesAssigned,
            parent_id: None,
            title: "Name who is accountable".to_owned(),
            detail: format!(
                "{} of {RESPONSIBILITIES} responsibilities have a holder",
                counted.responsibilities_held
            ),
        });
    }
    if counted.applicable > 0 && counted.scheduled < counted.applicable {
        steps.push(OpenStep {
            key: StepKey::ReviewsScheduled,
            parent_id: None,
            title: "Schedule control reviews".to_owned(),
            detail: format!(
                "{} of {} applicable controls scheduled",
                counted.scheduled, counted.applicable
            ),
        });
    }
    if counted.active_packs > 0 && !has_workspace_setup_policy {
        let open_policies: Vec<&JudgedPack> = counted
            .packs
            .iter()
            .filter(|entry| entry.policies.1 == 0 || entry.policies.0 < entry.policies.1)
            .collect();
        if !open_policies.is_empty() {
            if open_policies.iter().all(|entry| entry.policies.1 == 0) {
                if open_policies.iter().any(|entry| entry.pack.mapped > 0) {
                    steps.push(OpenStep {
                        key: StepKey::PoliciesInForce,
                        parent_id: Some("link".to_owned()),
                        title: "Link a policy".to_owned(),
                        detail: "No policies linked to mapped controls yet".to_owned(),
                    });
                }
            } else {
                let done: i64 = counted.packs.iter().map(|entry| entry.policies.0).sum();
                let total: i64 = counted.packs.iter().map(|entry| entry.policies.1).sum();
                steps.push(OpenStep {
                    key: StepKey::PoliciesInForce,
                    parent_id: None,
                    title: "Publish required policies".to_owned(),
                    detail: format!("{done} of {total} policies in force"),
                });
            }
        }
    }
    if counted.active_packs > 0 {
        let open_evidence: Vec<&JudgedPack> = counted
            .packs
            .iter()
            .filter(|entry| entry.documents.1 == 0 || entry.documents.0 < entry.documents.1)
            .collect();
        if !open_evidence.is_empty()
            && open_evidence.iter().all(|entry| entry.documents.1 == 0)
            && open_evidence.iter().any(|entry| entry.pack.mapped > 0)
        {
            steps.push(OpenStep {
                key: StepKey::EvidenceCollected,
                parent_id: None,
                title: "Add required evidence items".to_owned(),
                detail: "Mapped controls have no required evidence items yet".to_owned(),
            });
        }
    }
    if counted.assigned == 0 && has_in_force_policy {
        steps.push(OpenStep {
            key: StepKey::PoliciesAcknowledged,
            parent_id: None,
            title: "Assign policy acknowledgements".to_owned(),
            detail: "No policy assigned for acknowledgement yet".to_owned(),
        });
    }
    if counted.vendors == 0 || counted.tiered < counted.vendors {
        let (parent_id, title, detail) = if counted.vendors == 0 {
            ("none", "Add vendors", "No vendor listed yet".to_owned())
        } else {
            (
                "tier",
                "Tier vendors",
                format!("{} of {} vendors tiered", counted.tiered, counted.vendors),
            )
        };
        steps.push(OpenStep {
            key: StepKey::VendorsTiered,
            parent_id: Some(parent_id.to_owned()),
            title: title.to_owned(),
            detail,
        });
    }
    if counted.risks == 0 || counted.assessed < counted.risks {
        let detail = if counted.risks == 0 {
            "No risk recorded yet".to_owned()
        } else {
            format!(
                "{} of {} risks assessed and treated",
                counted.assessed, counted.risks
            )
        };
        steps.push(OpenStep {
            key: StepKey::RisksAssessed,
            parent_id: None,
            title: "Assess risks".to_owned(),
            detail,
        });
    }
    if counted.with_auditor == 0 {
        let (parent_id, title, detail) = if counted.engagements == 0 {
            (
                "none",
                "Create an engagement",
                "No engagement yet".to_owned(),
            )
        } else {
            (
                "invite",
                "Invite an auditor",
                format!("0 of {} engagements have an auditor", counted.engagements),
            )
        };
        steps.push(OpenStep {
            key: StepKey::AuditorInvited,
            parent_id: Some(parent_id.to_owned()),
            title: title.to_owned(),
            detail,
        });
    }
    steps
}

fn derive_connector_step(states: &[ConnectorState]) -> Option<OpenStep> {
    let (connectors_working, connectors) = setup_checklist::working(states.iter().copied());
    if connectors == 0 {
        Some(OpenStep {
            key: StepKey::ConnectorsWorking,
            parent_id: Some("none".to_owned()),
            title: "Connect a source".to_owned(),
            detail: "No connector set up yet".to_owned(),
        })
    } else if states.contains(&ConnectorState::NeverRun) {
        Some(OpenStep {
            key: StepKey::ConnectorsWorking,
            parent_id: Some("check".to_owned()),
            title: "Check connectors".to_owned(),
            detail: format!("{connectors_working} of {connectors} connectors working"),
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soc2(mapped: i64) -> ActivePack {
        ActivePack {
            origin: Origin::Shipped,
            framework: "aicpa-soc2-security".to_owned(),
            edition: "2017".to_owned(),
            name: "SOC 2".to_owned(),
            requirements: 33,
            mapped,
        }
    }

    fn custom(mapped: i64) -> ActivePack {
        ActivePack {
            origin: Origin::Custom,
            framework: "internal-ops".to_owned(),
            edition: "2026".to_owned(),
            name: "Internal operations".to_owned(),
            requirements: 4,
            mapped,
        }
    }

    #[test]
    fn empty_workspace_emits_only_actionable_program_steps() {
        let counted = Counted {
            available_packs: 22,
            ..Counted::default()
        };
        let keys: Vec<StepKey> = derive_program_steps(&counted, false, false)
            .into_iter()
            .map(|step| step.key)
            .collect();
        assert_eq!(
            keys,
            [
                StepKey::FrameworksActive,
                StepKey::ScopeRecorded,
                StepKey::ResponsibilitiesAssigned,
                StepKey::VendorsTiered,
                StepKey::RisksAssessed,
                StepKey::AuditorInvited,
            ]
        );
    }

    #[test]
    fn complete_workspace_emits_no_program_steps() {
        let counted = Counted {
            available_packs: 22,
            active_packs: 1,
            packs: vec![JudgedPack {
                pack: soc2(33),
                policies: (8, 8),
                documents: (34, 34),
            }],
            scope_kinds: SCOPE_KINDS,
            controls: 10,
            in_statement: 10,
            owned: 10,
            responsibilities_held: RESPONSIBILITIES,
            applicable: 10,
            scheduled: 10,
            assigned: 1,
            acknowledged: 1,
            connectors: 1,
            connectors_working: 1,
            vendors: 1,
            tiered: 1,
            risks: 1,
            assessed: 1,
            engagements: 1,
            with_auditor: 1,
        };
        assert!(derive_program_steps(&counted, false, true).is_empty());
    }

    #[test]
    fn requirements_mapped_picks_starter_single_pack_or_none() {
        let starter = Counted {
            active_packs: 1,
            packs: vec![JudgedPack {
                pack: soc2(0),
                policies: (0, 8),
                documents: (0, 0),
            }],
            ..Counted::default()
        };
        let step = derive_program_steps(&starter, false, false)
            .into_iter()
            .find(|step| step.key == StepKey::RequirementsMapped)
            .unwrap();
        assert_eq!(step.parent_id.as_deref(), Some("starter"));
        assert_eq!(step.title, "Add starter controls");

        let single = Counted {
            active_packs: 1,
            controls: 5,
            packs: vec![JudgedPack {
                pack: soc2(10),
                policies: (0, 8),
                documents: (0, 12),
            }],
            ..Counted::default()
        };
        let step = derive_program_steps(&single, true, false)
            .into_iter()
            .find(|step| step.key == StepKey::RequirementsMapped)
            .unwrap();
        assert_eq!(
            step.parent_id.as_deref(),
            Some("shipped/aicpa-soc2-security/2017")
        );
        assert_eq!(step.title, "Map controls to requirements");
        assert_eq!(step.detail, "10 of 33 requirements mapped");

        let many = Counted {
            active_packs: 2,
            controls: 5,
            packs: vec![
                JudgedPack {
                    pack: soc2(10),
                    policies: (0, 8),
                    documents: (0, 12),
                },
                JudgedPack {
                    pack: custom(1),
                    policies: (0, 0),
                    documents: (0, 0),
                },
            ],
            ..Counted::default()
        };
        let step = derive_program_steps(&many, true, false)
            .into_iter()
            .find(|step| step.key == StepKey::RequirementsMapped)
            .unwrap();
        assert_eq!(step.parent_id, None);
        assert_eq!(step.detail, "0 of 2 frameworks mapped");
    }

    #[test]
    fn policies_evidence_and_acknowledgements_deduplicate_cleanly() {
        let custom_mapped = Counted {
            active_packs: 1,
            controls: 2,
            in_statement: 2,
            applicable: 2,
            scheduled: 2,
            scope_kinds: SCOPE_KINDS,
            vendors: 1,
            tiered: 1,
            risks: 1,
            assessed: 1,
            engagements: 1,
            with_auditor: 1,
            responsibilities_held: RESPONSIBILITIES,
            packs: vec![JudgedPack {
                pack: custom(4),
                policies: (0, 0),
                documents: (0, 0),
            }],
            ..Counted::default()
        };
        let steps = derive_program_steps(&custom_mapped, false, true);
        let keys: Vec<StepKey> = steps.iter().map(|step| step.key).collect();
        assert_eq!(
            keys,
            [
                StepKey::PoliciesInForce,
                StepKey::EvidenceCollected,
                StepKey::PoliciesAcknowledged,
            ]
        );
        assert_eq!(steps[0].parent_id.as_deref(), Some("link"));
        assert_eq!(steps[0].title, "Link a policy");

        // When SetupPolicy already covers the workspace, policies_in_force is omitted.
        let covered = derive_program_steps(&custom_mapped, true, false);
        assert_eq!(
            covered.iter().map(|step| step.key).collect::<Vec<_>>(),
            [StepKey::EvidenceCollected]
        );
    }

    #[test]
    fn connector_step_surfaces_only_when_unset_or_never_run() {
        use ConnectorState::*;
        let none = derive_connector_step(&[NotSetUp, NotSetUp]).unwrap();
        assert_eq!(none.parent_id.as_deref(), Some("none"));
        assert_eq!(none.title, "Connect a source");

        let never_run = derive_connector_step(&[Healthy, Degraded, NeverRun]).unwrap();
        assert_eq!(never_run.parent_id.as_deref(), Some("check"));
        assert_eq!(never_run.title, "Check connectors");
        assert_eq!(never_run.detail, "1 of 3 connectors working");

        assert!(derive_connector_step(&[Healthy, Degraded, Failing, NotSetUp]).is_none());
    }
}
