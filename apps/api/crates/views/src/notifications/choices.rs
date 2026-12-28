//! What each member chose to hear about, and how: in their in-app inbox, and by email as it
//! happens, in their digest, or not at all. Where the workspace set up direct Slack messages, also
//! as one of those.
//!
//! For each channel, a member's own choice wins; without one, the workspace default an operator set
//! applies; without that, the product's default for the category. Which categories a member can choose for depends
//! on their effective permissions: a member is only asked about events that can reach them.

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    access::{self, Member},
    capabilities::Capability,
    control_register::evidence_requests::roles::ASSIGNEES,
    notification_events::NotificationCategory,
    route_guard::READ_CHECKS_OR_APPROVE,
};

/// A member changed how notices reach them; what they chose stays in their own settings.
const EVENT_MEMBER_CHOICES_CHANGED: &str = "member_notifications_changed";

/// How events of one kind reach a member.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    /// One message per event, sent when it happens.
    Immediate,
    /// Listed in the member's next digest.
    Digest,
    /// Not sent.
    Off,
}

impl Choice {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::Digest => "digest",
            Self::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "immediate" => Some(Self::Immediate),
            "digest" => Some(Self::Digest),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Whose choice applied to a message.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChoiceSource {
    /// The member chose it.
    Member,
    /// The workspace default an operator set.
    Workspace,
    /// The product's default for the member's role.
    Role,
}

impl ChoiceSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Workspace => "workspace",
            Self::Role => "role",
        }
    }
}

/// How often a member's digest is sent.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DigestCadence {
    Daily,
    Weekly,
    Off,
}

impl DigestCadence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "daily" => Some(Self::Daily),
            "weekly" => Some(Self::Weekly),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// The categories a member chooses for, in the order they are listed. The work digest is not one
/// of them: its cadence is chosen on its own.
pub const CHOOSABLE: [NotificationCategory; 7] = [
    NotificationCategory::Assignments,
    NotificationCategory::Approvals,
    NotificationCategory::DueReminders,
    NotificationCategory::AuditorFollowUps,
    NotificationCategory::FailedChecks,
    NotificationCategory::ConnectorHealth,
    NotificationCategory::EngagementAccess,
];

pub fn is_choosable(category: NotificationCategory) -> bool {
    CHOOSABLE.contains(&category)
}

/// Only offer categories whose events can reach this member.
pub fn eligible(category: NotificationCategory, member: &Member) -> bool {
    use NotificationCategory as C;
    let holds = |capability| member.reach(capability).is_some();
    match category {
        C::Assignments => !member.is_reviewer(),
        C::DueReminders | C::WorkDigest => true,
        // The decision on submitted evidence reaches whoever submitted it, participants too.
        C::Approvals => {
            ASSIGNEES.admits(member)
                || holds(Capability::Approval)
                || holds(Capability::ProgramManagement)
        }
        C::AuditorFollowUps => member.is_reviewer() || holds(Capability::ProgramManagement),
        // An administrator alone cannot open checks.
        C::FailedChecks => {
            holds(Capability::ProgramManagement)
                || (holds(Capability::WorkspaceAdministration)
                    && READ_CHECKS_OR_APPROVE.admits(member))
        }
        C::ConnectorHealth => {
            holds(Capability::ProgramManagement) || holds(Capability::WorkspaceAdministration)
        }
        C::EngagementAccess => member.is_reviewer(),
    }
}

/// The product's default for the inbox: every event a member can receive shows there.
pub const PRODUCT_IN_APP: bool = true;

/// The product's default: failed checks wait for the digest, so a sweep never floods anyone;
/// everything else is sent as it happens.
pub const fn product_default(category: NotificationCategory) -> Choice {
    match category {
        NotificationCategory::FailedChecks => Choice::Digest,
        _ => Choice::Immediate,
    }
}

#[derive(FromRow)]
struct ChoiceRow {
    member_choice: Option<String>,
    member_in_app: Option<bool>,
    workspace_choice: Option<String>,
    workspace_in_app: Option<bool>,
    member_slack: Option<bool>,
    slack_connected: bool,
    cadence: Option<String>,
}

/// What applies to one active member for one category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied {
    /// How the event reaches the member by email.
    pub choice: Choice,
    pub source: ChoiceSource,
    pub cadence: DigestCadence,
    /// Whether the event shows in the member's in-app inbox.
    pub in_app: bool,
    /// Whether the member gets a direct Slack message, and whose choice that was. False while the
    /// workspace has not set them up.
    pub slack: bool,
    pub slack_source: ChoiceSource,
}

impl Applied {
    /// Whether anything is sent: an event chosen for the digest is dropped when the digest is off.
    pub fn sends(self) -> bool {
        match self.choice {
            Choice::Immediate => true,
            Choice::Digest => self.cadence != DigestCadence::Off,
            Choice::Off => false,
        }
    }
}

/// The choice that applies to an active member for `category`, or `None` when they are not an
/// active member. The work digest's choice is the digest itself, set by the member's cadence.
pub async fn applied(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    category: NotificationCategory,
) -> Result<Option<Applied>, sqlx::Error> {
    let row: Option<ChoiceRow> = sqlx::query_as(
        "SELECT mp.email AS member_choice, mp.in_app AS member_in_app,
                wd.email AS workspace_choice, wd.in_app AS workspace_in_app,
                mp.slack AS member_slack,
                EXISTS (SELECT FROM workspace_slack_messages direct
                        WHERE direct.workspace_id = m.workspace_id) AS slack_connected,
                s.digest_cadence AS cadence
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         LEFT JOIN member_notification_preferences mp
             ON mp.workspace_id = m.workspace_id AND mp.member_id = m.member_id
            AND mp.category = $3
         LEFT JOIN workspace_notification_defaults wd
             ON wd.workspace_id = m.workspace_id AND wd.category = $3
         LEFT JOIN member_notification_settings s
             ON s.workspace_id = m.workspace_id AND s.member_id = m.member_id
         WHERE m.workspace_id = $1 AND m.member_id = $2 AND p.deactivated_at IS NULL",
    )
    .bind(workspace)
    .bind(member)
    .bind(category.as_str())
    .fetch_optional(connection)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let cadence = row
        .cadence
        .as_deref()
        .and_then(DigestCadence::parse)
        .unwrap_or(DigestCadence::Daily);
    if category == NotificationCategory::WorkDigest {
        let source = if row.cadence.is_some() {
            ChoiceSource::Member
        } else {
            ChoiceSource::Role
        };
        return Ok(Some(Applied {
            choice: Choice::Digest,
            source,
            cadence,
            in_app: false,
            slack: false,
            slack_source: source,
        }));
    }
    let (choice, source) = resolve(
        category,
        row.member_choice.as_deref(),
        row.workspace_choice.as_deref(),
    );
    Ok(Some(Applied {
        choice,
        source,
        cadence,
        in_app: resolve_in_app(row.member_in_app, row.workspace_in_app),
        slack: row.slack_connected && resolve_slack(row.member_slack, choice),
        slack_source: if row.member_slack.is_some() {
            ChoiceSource::Member
        } else {
            source
        },
    }))
}

/// Whether an event is sent as a direct Slack message: the member's own choice, else like their
/// email, so that what they get at once by email also reaches them there.
pub fn resolve_slack(member: Option<bool>, email: Choice) -> bool {
    member.unwrap_or(email == Choice::Immediate)
}

/// Whether an event shows in the inbox: the member's own choice, else the workspace default, else
/// the product default.
pub fn resolve_in_app(member: Option<bool>, workspace: Option<bool>) -> bool {
    member.or(workspace).unwrap_or(PRODUCT_IN_APP)
}

/// A stored choice for one category, by channel; a channel left `None` follows the default.
#[derive(Clone, Debug, Eq, FromRow, PartialEq)]
pub struct Stored {
    pub category: String,
    pub email: Option<String>,
    pub in_app: Option<bool>,
    /// Kept for a member only: a workspace sets no default for Slack.
    pub slack: Option<bool>,
}

/// A member's own choice, else the workspace default, else the product default.
pub fn resolve(
    category: NotificationCategory,
    member_choice: Option<&str>,
    workspace_choice: Option<&str>,
) -> (Choice, ChoiceSource) {
    if let Some(choice) = member_choice.and_then(Choice::parse) {
        return (choice, ChoiceSource::Member);
    }
    if let Some(choice) = workspace_choice.and_then(Choice::parse) {
        return (choice, ChoiceSource::Workspace);
    }
    (product_default(category), ChoiceSource::Role)
}

/// The workspace defaults an operator set, by category.
pub async fn workspace_defaults(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Stored>, sqlx::Error> {
    sqlx::query_as(
        "SELECT category, email, in_app, NULL::boolean AS slack FROM workspace_notification_defaults
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
}

/// A member's own choices, by category.
pub async fn member_choices(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Vec<Stored>, sqlx::Error> {
    sqlx::query_as(
        "SELECT category, email, in_app, slack FROM member_notification_preferences
         WHERE workspace_id = $1 AND member_id = $2 ORDER BY category",
    )
    .bind(workspace)
    .bind(member)
    .fetch_all(connection)
    .await
}

/// The member's digest cadence, daily when they never chose one.
pub async fn cadence(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<DigestCadence, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT digest_cadence FROM member_notification_settings
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await?;
    Ok(raw
        .as_deref()
        .and_then(DigestCadence::parse)
        .unwrap_or(DigestCadence::Daily))
}

/// Everything a member chose about notices: per category, and how often the digest comes.
#[derive(Eq, PartialEq)]
pub struct Chosen(Vec<Stored>, DigestCadence);

pub async fn chosen(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Chosen, sqlx::Error> {
    Ok(Chosen(
        member_choices(connection, workspace, member).await?,
        cadence(connection, workspace, member).await?,
    ))
}

/// Records in Activity that the member's choices are no longer `before`; saving the same choices
/// again records nothing.
pub async fn record_change(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    before: &Chosen,
) -> Result<(), sqlx::Error> {
    if chosen(connection, workspace, member).await? == *before {
        return Ok(());
    }
    access::event(
        connection,
        workspace,
        member,
        EVENT_MEMBER_CHOICES_CHANGED,
        None,
    )
    .await
}

/// Saves a member's choice for one category on every channel. A channel whose choice equals the
/// default that would apply without it is not kept, so the member keeps following that default
/// when it changes. `slack` is what is kept for Slack, `None` to follow the email choice.
#[allow(clippy::too_many_arguments)]
pub async fn save_member_choice(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    category: NotificationCategory,
    choice: Choice,
    in_app: bool,
    slack: Option<bool>,
    default: Choice,
    default_in_app: bool,
) -> Result<(), sqlx::Error> {
    let email = (choice != default).then_some(choice.as_str());
    let in_app = (in_app != default_in_app).then_some(in_app);
    if email.is_none() && in_app.is_none() && slack.is_none() {
        sqlx::query(
            "DELETE FROM member_notification_preferences
             WHERE workspace_id = $1 AND member_id = $2 AND category = $3",
        )
        .bind(workspace)
        .bind(member)
        .bind(category.as_str())
        .execute(connection)
        .await?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO member_notification_preferences
             (workspace_id, member_id, category, in_app, email, slack, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, statement_timestamp())
         ON CONFLICT (workspace_id, member_id, category) DO UPDATE
             SET email = EXCLUDED.email, in_app = EXCLUDED.in_app, slack = EXCLUDED.slack,
                 updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(member)
    .bind(category.as_str())
    .bind(in_app)
    .bind(email)
    .bind(slack)
    .execute(connection)
    .await?;
    Ok(())
}

/// Turns off one kind of email for a member, keeping their in-app and Slack choices: what an
/// unsubscribe link does. Slack messages they got because of the email choice go on.
pub async fn turn_off_email(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    category: NotificationCategory,
) -> Result<(), sqlx::Error> {
    if category == NotificationCategory::WorkDigest {
        return save_cadence(connection, workspace, member, DigestCadence::Off).await;
    }
    let slack = applied(connection, workspace, member, category)
        .await?
        .and_then(|applied| applied.slack.then_some(true));
    sqlx::query(
        "INSERT INTO member_notification_preferences
             (workspace_id, member_id, category, in_app, email, slack, updated_at)
         VALUES ($1, $2, $3, NULL, 'off', $4, statement_timestamp())
         ON CONFLICT (workspace_id, member_id, category) DO UPDATE
             SET email = 'off',
                 slack = COALESCE(member_notification_preferences.slack, EXCLUDED.slack),
                 updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(member)
    .bind(category.as_str())
    .bind(slack)
    .execute(connection)
    .await?;
    Ok(())
}

/// Saves a member's digest cadence.
pub async fn save_cadence(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    cadence: DigestCadence,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO member_notification_settings
             (workspace_id, member_id, digest_cadence, updated_at)
         VALUES ($1, $2, $3, statement_timestamp())
         ON CONFLICT (workspace_id, member_id) DO UPDATE
             SET digest_cadence = EXCLUDED.digest_cadence, updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(member)
    .bind(cadence.as_str())
    .execute(connection)
    .await?;
    Ok(())
}

/// Saves the workspace default for one category on both channels; a channel equal to the product
/// default is not kept, and a category with neither removes the row.
pub async fn save_workspace_default(
    connection: &mut PgConnection,
    workspace: &str,
    actor: &str,
    category: NotificationCategory,
    choice: Choice,
    in_app: bool,
) -> Result<(), sqlx::Error> {
    let email = (choice != product_default(category)).then_some(choice.as_str());
    let in_app = (in_app != PRODUCT_IN_APP).then_some(in_app);
    if email.is_none() && in_app.is_none() {
        sqlx::query(
            "DELETE FROM workspace_notification_defaults
             WHERE workspace_id = $1 AND category = $2",
        )
        .bind(workspace)
        .bind(category.as_str())
        .execute(connection)
        .await?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO workspace_notification_defaults
             (workspace_id, category, email, in_app, updated_by_member_id, updated_at)
         VALUES ($1, $2, $3, $4, $5, statement_timestamp())
         ON CONFLICT (workspace_id, category) DO UPDATE
             SET email = EXCLUDED.email,
                 in_app = EXCLUDED.in_app,
                 updated_by_member_id = EXCLUDED.updated_by_member_id,
                 updated_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(category.as_str())
    .bind(email)
    .bind(in_app)
    .bind(actor)
    .execute(connection)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{access::Role, capabilities::Preset};
    use NotificationCategory as C;

    #[test]
    fn each_role_is_asked_only_about_events_that_reach_it() {
        let reviewer: Vec<_> = CHOOSABLE
            .into_iter()
            .filter(|category| eligible(*category, &Member::new("w", "m", Role::Reviewer, &[])))
            .collect();
        assert_eq!(
            reviewer,
            [C::DueReminders, C::AuditorFollowUps, C::EngagementAccess]
        );
        let participant: Vec<_> = CHOOSABLE
            .into_iter()
            .filter(|category| eligible(*category, &Member::new("w", "m", Role::Participant, &[])))
            .collect();
        assert_eq!(participant, [C::Assignments, C::Approvals, C::DueReminders]);
        let contributor: Vec<_> = CHOOSABLE
            .into_iter()
            .filter(|category| {
                eligible(
                    *category,
                    &Member::new("w", "m", Role::Operator, &[Preset::Contributor]),
                )
            })
            .collect();
        assert_eq!(contributor, [C::Assignments, C::Approvals, C::DueReminders]);
        let manager: Vec<_> = CHOOSABLE
            .into_iter()
            .filter(|category| {
                eligible(
                    *category,
                    &Member::new("w", "m", Role::Operator, &[Preset::ComplianceManager]),
                )
            })
            .collect();
        assert!(manager.contains(&C::FailedChecks));
        assert!(manager.contains(&C::AuditorFollowUps));
        assert!(!manager.contains(&C::EngagementAccess));
        let administrator = |presets: &[Preset]| {
            eligible(
                C::FailedChecks,
                &Member::new("w", "m", Role::Operator, presets),
            )
        };
        assert!(!administrator(&[Preset::Administrator]));
        assert!(administrator(&[
            Preset::Administrator,
            Preset::ControlOwner
        ]));
    }
}
