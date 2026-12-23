//! What the directory says about a membership that closed with a departure and opens again. The
//! departure is a row of `policy_directory_person_departures`, `closed` below.

use sqlx::PgConnection;

/// SQL: the directory's user `provisioned` whose role at the closing came from its groups. A role
/// given by hand, or a custom one, is not the directory's to change.
fn provisioned(closed: &str) -> String {
    format!(
        "(provisioned.workspace_id, provisioned.member_id)
             = ({closed}.workspace_id, {closed}.closed_member_id)
         AND {closed}.closed_custom_role_id IS NULL
         AND (({closed}.closed_role = 'participant' AND cardinality(provisioned.applied_presets) = 0)
              OR ({closed}.closed_role = 'operator' AND cardinality(provisioned.applied_presets) > 0
                  AND {closed}.closed_presets = provisioned.applied_presets))"
    )
}

/// SQL: the presets the groups of the user `provisioned` give now.
const GROUP_PRESETS: &str = "ARRAY(SELECT DISTINCT member_group.preset
         FROM scim_memberships membership
         JOIN scim_groups member_group
           ON (member_group.workspace_id, member_group.id)
              = (membership.workspace_id, membership.group_id)
         WHERE membership.workspace_id = provisioned.workspace_id
           AND membership.user_id = provisioned.id AND member_group.preset IS NOT NULL
         ORDER BY member_group.preset)";

/// SQL: the presets the membership that `closed` ended opens again with: those of its directory
/// groups today when it had them from there, else the ones it had.
pub fn current_presets_sql(closed: &str) -> String {
    format!(
        "COALESCE((SELECT {GROUP_PRESETS} FROM scim_users provisioned WHERE {}),
                  {closed}.closed_presets)",
        provisioned(closed),
    )
}

/// SQL: the role that goes with [`current_presets_sql`].
pub fn current_role_sql(closed: &str) -> String {
    format!(
        "COALESCE((SELECT CASE WHEN cardinality({GROUP_PRESETS}) > 0
                               THEN 'operator'::workspace_role ELSE 'participant' END
                   FROM scim_users provisioned WHERE {}),
                  {closed}.closed_role)",
        provisioned(closed),
    )
}

/// Records that the membership opened again with the presets of its groups today, so the next sync
/// still owns them.
pub async fn settle_reopened(
    connection: &mut PgConnection,
    workspace: &str,
    departure: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE scim_users provisioned SET applied_presets = {GROUP_PRESETS}
         FROM policy_directory_person_departures closed
         WHERE closed.workspace_id = $1 AND closed.id = $2 AND {}",
        provisioned("closed"),
    )))
    .bind(workspace)
    .bind(departure)
    .execute(connection)
    .await?;
    Ok(())
}

/// The directory ended the account itself, so undoing a departure no longer opens it again.
pub(super) async fn directory_ended(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE policy_directory_person_departures SET closed_at = NULL
         WHERE workspace_id = $1 AND closed_member_id = $2 AND rejoined_at IS NULL",
    )
    .bind(workspace)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(())
}
