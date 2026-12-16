//! The permission matrix: what each internal preset may do, and how far. It is the only list of
//! internal permissions. The route guard admits an internal member to a route by it, handlers ask
//! it how far a member reaches through `Member`, `GET /api/session` serves the member's
//! capabilities to the web app, which hides actions with them, and `docs/permissions.md` publishes
//! it (a test compares the two).
//!
//! External members (reviewer, tester, participant) hold no preset: a route names the external
//! roles it admits.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A named set of capabilities an internal member holds. A member may hold several.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
    ToSchema,
    sqlx::Type,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "member_preset", rename_all = "snake_case")]
pub enum Preset {
    Administrator,
    ComplianceManager,
    ControlOwner,
    Contributor,
    Approver,
}

/// Every preset, in the order the matrix and the docs list them.
pub const PRESETS: [Preset; 5] = [
    Preset::Administrator,
    Preset::ComplianceManager,
    Preset::ControlOwner,
    Preset::Contributor,
    Preset::Approver,
];

/// What a route requires of an internal member.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Members, connectors and deployment settings.
    WorkspaceAdministration,
    /// Frameworks, scope, controls, risks, policies, vendors and audit engagements.
    ProgramManagement,
    /// Work on controls, evidence requests, tasks and documents.
    Contribution,
    /// Decisions that approve: publishing a policy, approving a vendor, deciding a check exception
    /// and deciding a risk acceptance.
    Approval,
    /// The settings each test judges with, set on the test's page.
    TestSettings,
    /// Data subject requests: reading restricted identifying requester details, logging and
    /// managing requests, and running retention anonymisation.
    Privacy,
    /// Legal holds overriding evidence retention rules until explicitly released with a reason.
    LegalHold,
}

pub const CAPABILITIES: [Capability; 7] = [
    Capability::WorkspaceAdministration,
    Capability::ProgramManagement,
    Capability::Contribution,
    Capability::Approval,
    Capability::TestSettings,
    Capability::Privacy,
    Capability::LegalHold,
];

/// How far a capability reaches. A wider reach admits every route a narrower one does.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// The evidence requests and remediation tasks assigned to the member.
    AssignedWork,
    /// Reads every control; changes, adds evidence, requests evidence and reviews submissions
    /// only on controls the member owns, besides the work assigned to them.
    OwnControls,
    /// Every record of the workspace.
    Workspace,
}

/// One cell of the matrix.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    pub capability: Capability,
    pub reach: Reach,
}

/// The matrix: each preset with the capabilities it grants and how far.
pub const MATRIX: [(Preset, &[Grant]); 5] = [
    (
        Preset::Administrator,
        &[
            Grant {
                capability: Capability::WorkspaceAdministration,
                reach: Reach::Workspace,
            },
            Grant {
                capability: Capability::TestSettings,
                reach: Reach::Workspace,
            },
            Grant {
                capability: Capability::LegalHold,
                reach: Reach::Workspace,
            },
        ],
    ),
    (
        Preset::ComplianceManager,
        &[
            Grant {
                capability: Capability::ProgramManagement,
                reach: Reach::Workspace,
            },
            Grant {
                capability: Capability::Contribution,
                reach: Reach::Workspace,
            },
            Grant {
                capability: Capability::Approval,
                reach: Reach::Workspace,
            },
            Grant {
                capability: Capability::TestSettings,
                reach: Reach::Workspace,
            },
            Grant {
                capability: Capability::Privacy,
                reach: Reach::Workspace,
            },
        ],
    ),
    (
        Preset::ControlOwner,
        &[Grant {
            capability: Capability::Contribution,
            reach: Reach::OwnControls,
        }],
    ),
    (
        Preset::Contributor,
        &[Grant {
            capability: Capability::Contribution,
            reach: Reach::AssignedWork,
        }],
    ),
    (
        Preset::Approver,
        &[Grant {
            capability: Capability::Approval,
            reach: Reach::Workspace,
        }],
    ),
];

/// The presets an internal member holds when none are named: those every internal member held
/// before presets existed, so an upgrade or an older client changes nothing. Migration 0108 gives
/// them to every existing internal member and to one added without presets.
pub const UNCHANGED_INTERNAL_MEMBER: [Preset; 2] =
    [Preset::Administrator, Preset::ComplianceManager];

/// The grants of one preset.
pub fn grants(preset: Preset) -> &'static [Grant] {
    MATRIX
        .iter()
        .find(|(row, _)| *row == preset)
        .map(|(_, grants)| *grants)
        .unwrap_or(&[])
}

/// How far the presets reach with a capability, or `None` when none grants it.
pub fn reach(presets: &[Preset], capability: Capability) -> Option<Reach> {
    presets
        .iter()
        .flat_map(|preset| grants(*preset))
        .filter(|grant| grant.capability == capability)
        .map(|grant| grant.reach)
        .max()
}

/// Every capability the presets grant, each at its widest reach, in matrix order.
pub fn held(presets: &[Preset]) -> Vec<Grant> {
    CAPABILITIES
        .into_iter()
        .filter_map(|capability| {
            reach(presets, capability).map(|reach| Grant { capability, reach })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unchanged_internal_member_holds_every_capability_across_the_workspace() {
        assert_eq!(
            held(&UNCHANGED_INTERNAL_MEMBER),
            CAPABILITIES
                .into_iter()
                .map(|capability| Grant {
                    capability,
                    reach: Reach::Workspace
                })
                .collect::<Vec<_>>()
        );
    }
}
