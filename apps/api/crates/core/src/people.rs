//! People as API responses name them: the member ID with the display name from the member's
//! profile in the same workspace, and whether they still belong to it. A member is looked up only
//! inside the workspace of the record that names them, never across workspaces.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::access::Role;

/// How the screens name a member who has no display name.
pub const NAME_NOT_SET: &str = "Name not set";

/// A person a record names (owner, reviewer, recorder, actor, ...). `displayName` is empty when
/// the member never set one.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PersonRef {
    pub id: String,
    pub display_name: String,
    /// Whether the member still belongs to this workspace, in any role. Whether they may still
    /// own or be assigned work is a separate field of the record. Sent to operators only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub active: Option<bool>,
    /// Whether the member may open the record that names them, on the owners of vendors,
    /// vulnerabilities and incidents. Sent to operators only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub can_open: Option<bool>,
}

impl PersonRef {
    /// The name, or the member ID when none is recorded, for a file that must always say who.
    pub fn name_or_id(&self) -> &str {
        if self.display_name.is_empty() {
            &self.id
        } else {
            &self.display_name
        }
    }

    /// The name, or [`NAME_NOT_SET`] when none is recorded, for a list a person downloads.
    pub fn name_or_not_set(&self) -> &str {
        match self.display_name.trim() {
            "" => NAME_NOT_SET,
            name => name,
        }
    }
}

/// A record that names people.
pub trait NamesPeople {
    /// Every person the record names.
    fn people(&mut self) -> Vec<&mut PersonRef>;
}

impl NamesPeople for PersonRef {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![self]
    }
}

/// Leaves membership status out of `records` unless `viewer` is an operator: testers, reviewers
/// and participants see who a record names, never whether that member left the workspace.
pub fn as_seen_by<'a, T: NamesPeople + 'a>(
    viewer: Role,
    records: impl IntoIterator<Item = &'a mut T>,
) {
    if viewer == Role::Operator {
        return;
    }
    for record in records {
        for person in record.people() {
            person.active = None;
            person.can_open = None;
        }
    }
}

/// SQL literal: a member profile's display name, falling back to its contact email when no
/// display name was recorded. Pass a table alias (for example `"p"`), or no argument for an
/// unqualified `workspace_member_profiles` reference.
#[macro_export]
macro_rules! profile_display_name_sql {
    () => {
        "COALESCE(display_name, contact_email)"
    };
    ($alias:literal) => {
        concat!(
            "COALESCE(",
            $alias,
            ".display_name, ",
            $alias,
            ".contact_email)"
        )
    };
}
pub use crate::profile_display_name_sql;

/// The display names of `members` in `workspace`, by member ID. A member without one is left out:
/// the email address never stands in for it.
pub async fn display_names(
    conn: &mut sqlx::PgConnection,
    workspace: &str,
    members: &[String],
) -> Result<std::collections::BTreeMap<String, String>, sqlx::Error> {
    if members.is_empty() {
        return Ok(Default::default());
    }
    let names: Vec<(String, String)> = sqlx::query_as(
        "SELECT member_id, display_name FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = ANY($2) AND display_name IS NOT NULL",
    )
    .bind(workspace)
    .bind(members)
    .fetch_all(conn)
    .await?;
    Ok(names.into_iter().collect())
}

/// SQL literal: the member `$member` of workspace `$workspace` (both SQL expressions given as
/// string literals) as a person object, or NULL when `$member` is NULL. `active` is whether the
/// member still belongs to the workspace, in any role. Qualify a column `$member` with its table:
/// the lookups have `member_id` columns of their own.
#[macro_export]
macro_rules! person_sql {
    ($workspace:literal, $member:literal) => {
        concat!(
            "CASE WHEN ",
            $member,
            " IS NULL THEN NULL WHEN ",
            $member,
            " LIKE 'service:%' THEN
                jsonb_build_object('id', ",
            $member,
            ", 'displayName',
                  COALESCE((SELECT sa.name FROM service_accounts sa WHERE sa.workspace_id = ",
            $workspace,
            " AND 'service:' || sa.id = ",
            $member,
            "), ''))
              ELSE jsonb_build_object(
                'id', ",
            $member,
            ",
                'displayName', COALESCE((SELECT ",
            $crate::profile_display_name_sql!("profile"),
            " FROM workspace_member_profiles profile
                                         WHERE (profile.workspace_id, profile.member_id) = (",
            $workspace,
            ", ",
            $member,
            ")), ''),
                'active', EXISTS (SELECT 1 FROM workspace_members belongs
                                  WHERE (belongs.workspace_id, belongs.member_id) = (",
            $workspace,
            ", ",
            $member,
            "))
             ) END"
        )
    };
}
pub use crate::person_sql;

/// [`person_sql`] for SQL expressions known only at run time.
pub fn person_json(workspace: &str, member: &str) -> String {
    format!(
        person_sql!("{workspace}", "{member}"),
        workspace = workspace,
        member = member
    )
}

/// [`person_json`] for the owner of a record, never NULL, with whether they can open it: `opens` is that
/// SQL predicate, usually [`Admits::holder_sql`](crate::route_guard::Admits::holder_sql).
pub fn owner_json(workspace: &str, member: &str, opens: &str) -> String {
    format!(
        "(({}) || jsonb_build_object('canOpen', {opens}))",
        person_json(workspace, member),
    )
}

/// Test helper: `value` as a tester, reviewer or participant reads it: every person object
/// without its membership status.
#[cfg(any(test, feature = "test-support"))]
pub fn without_status(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let person = map.contains_key("id") && map.contains_key("displayName");
            serde_json::Value::Object(
                map.iter()
                    .filter(|(key, _)| !(person && matches!(key.as_str(), "active" | "canOpen")))
                    .map(|(key, item)| (key.clone(), without_status(item)))
                    .collect(),
            )
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(without_status).collect())
        }
        other => other.clone(),
    }
}

/// Test helper: `value` as read after member `id` left the workspace, so every person object
/// naming them is no longer active.
#[cfg(any(test, feature = "test-support"))]
pub fn mark_left(value: &mut serde_json::Value, id: &str) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("id").and_then(|value| value.as_str()) == Some(id)
                && map.contains_key("displayName")
                && map.contains_key("active")
            {
                map.insert("active".into(), serde_json::Value::Bool(false));
                if let Some(can_open) = map.get_mut("canOpen") {
                    *can_open = serde_json::Value::Bool(false);
                }
            }
            map.values_mut().for_each(|value| mark_left(value, id));
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(|value| mark_left(value, id)),
        _ => {}
    }
}
