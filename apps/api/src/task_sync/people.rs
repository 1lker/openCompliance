//! Whom a task sync set-up may act for.
use super::Result;
use crate::{
    access::{self, Member},
    members::store::beyond_rights,
};
use sqlx::PgConnection;

/// Who saved a set-up in the app, or entered the signing secret it keeps.
#[derive(Clone, Debug)]
pub(super) struct Author {
    /// Absent when it is not known, which counts as nobody who may map anyone.
    pub(super) member_id: Option<String>,
    /// Whether they held the Administrator preset then.
    pub(super) administrator: bool,
}
async fn member(db: &mut PgConnection, workspace: &str, id: &str) -> Result<Member> {
    sqlx::query("SELECT 1 FROM workspace_members WHERE workspace_id=$1 AND member_id=$2 FOR SHARE")
        .bind(workspace)
        .bind(id)
        .fetch_one(&mut *db)
        .await?;
    let actor = sqlx::query_as::<_, Member>(
        "SELECT * FROM effective_workspace_members WHERE workspace_id=$1 AND member_id=$2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_one(&mut *db)
    .await?;
    if access::ended::has_ended(db, workspace, id).await? {
        return Err("expired".into());
    }
    Ok(actor)
}
/// The member a provider user is mapped to, when everybody in `authors` may act for them. This is
/// the only way a delivery gets a member, so that none acts without the comparison.
pub(super) async fn mapped_member(
    db: &mut PgConnection,
    workspace: &str,
    id: &str,
    authors: &[Author],
) -> Result<Member> {
    let mapped = member(db, workspace, id).await?;
    if !refused_members(db, workspace, &[id], authors)
        .await?
        .is_empty()
    {
        return Err("mapped member has more rights".into());
    }
    Ok(mapped)
}
/// Those of `members` a set-up may not act for. Everybody in `authors` maps only members they may
/// manage. They are read as they are now, because either side may have gained or lost rights since.
/// What an Administrator set up stays in force after they leave. A server file has no authors.
pub(super) async fn refused_members(
    db: &mut PgConnection,
    workspace: &str,
    members: &[&str],
    authors: &[Author],
) -> std::result::Result<Vec<String>, sqlx::Error> {
    let mut refused = Vec::new();
    for author in authors {
        let current = sqlx::query_as::<_, Member>(
            "SELECT * FROM effective_workspace_members WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(&author.member_id)
        .fetch_optional(&mut *db)
        .await?;
        match current {
            Some(current) if current.has_workspace_administration() => {
                refused.extend(beyond_rights(db, workspace, members, &current).await?);
            }
            None if author.member_id.is_some()
                && author.administrator
                && left_as_administrator(db, workspace, author.member_id.as_deref()).await? => {}
            _ => return Ok(members.iter().map(|id| (*id).to_owned()).collect()),
        }
    }
    Ok(refused)
}
/// Whether the role a member who has left held last included the Administrator preset.
async fn left_as_administrator(
    db: &mut PgConnection,
    workspace: &str,
    member: Option<&str>,
) -> std::result::Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE((
             SELECT 'administrator' = ANY (e.presets) FROM access_events e
              WHERE e.workspace_id = $1 AND e.member_id = $2 AND e.presets IS NOT NULL
              ORDER BY e.id DESC LIMIT 1), true)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(db)
    .await
}
