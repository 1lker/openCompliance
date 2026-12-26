use super::super::{Source, WorkAction, WorkKind};
use crate::devices::statements;

/// The request to state the settings of the member's own computer, for a first statement or a renewal.
/// Each person states their own, so there is no team view; program management follows the statements
/// under People > Devices.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::DeviceStatement,
    action: WorkAction::StateOwnComputer,
    asks: statements::STAFF,
    grouped: false,
    items: statements::open_work_sql,
    everyone_items: None,
    no_owner_items: None,
};
