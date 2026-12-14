use super::super::{Source, WorkAction, WorkKind};
use crate::record_comments::{COMMENTERS, open_mentions_sql};

/// Comments that mention the member on a record they may still read, waiting since the comment
/// until the member replies on the record or marks the mention done.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::Mention,
    action: WorkAction::Respond,
    asks: COMMENTERS,
    grouped: false,
    items: open_mentions_sql,
    everyone_items: None,
    no_owner_items: None,
};
