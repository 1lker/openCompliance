//! Read the last collection for the current target. Never search backwards for
//! a successful run and never interpret check outcomes or HR matches as access.
use super::{Health, Provider, ReviewIdentity};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;

pub struct Receipt {
    pub fetched_at: DateTime<Utc>,
    pub rows: Vec<ReviewIdentity>,
}

struct Projection {
    target: &'static str,
    list: &'static str,
    failure: &'static str,
    /// SQL for whether the run read everything the account list needs.
    complete: &'static str,
}

/// A run that reads only what its tests need is as complete as its account list.
const WHOLE_RUN: &str = "complete";

/// A Doppler run without the optional service account token, or an Anthropic run that may not list
/// every kind of API key, is incomplete although every member was read. `source_error` is what
/// stopped the member read.
const MEMBERS_READ: &str = "COALESCE(receipt->'inputs'->'source_error' = 'null'::jsonb, false)";

fn projection(provider: Provider) -> Option<Projection> {
    use Provider::*;
    let (target, list, failure) = match provider {
        Supabase | Vercel | Cloudflare | Netlify => ("target", "members", "membersError"),
        Sentry | Notion | Zendesk => ("target", "members", "sourceError"),
        Anthropic => ("target", "users", "source_error"),
        Doppler => ("target", "members", "source_error"),
        Jumpcloud => ("org_id", "users", "usersError"),
        Render => ("target_id", "members", "membersError"),
        MongodbAtlas => ("target_id", "orgUsers", "orgUsersError"),
        Bitbucket => ("bb_workspace", "members", "membersFailure"),
        Onepassword => ("account_id", "users", "usersError"),
        Knowbe4 => ("base_url", "users", "sourceError"),
        Pagerduty => ("target_id", "users", "usersError"),
        Snowflake => ("account", "users", "usersError"),
        _ => return None,
    };
    Some(Projection {
        target,
        list,
        failure,
        complete: match provider {
            Anthropic | Doppler => MEMBERS_READ,
            _ => WHOLE_RUN,
        },
    })
}

pub fn supported(provider: Provider) -> bool {
    projection(provider).is_some()
}

/// Whether the connection's health keeps the latest list out of a review. A degraded connection
/// does, except where a run says itself that the members were read and only another read failed.
pub(super) fn blocked(provider: Provider, health: Health) -> bool {
    match health {
        Health::Failing => true,
        Health::Degraded => {
            projection(provider).is_none_or(|projection| projection.complete == WHOLE_RUN)
        }
        _ => false,
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct Run {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    inputs: Option<Value>,
}

// Discovery and capture must agree on the exact scoped run. Listing sources
// needs just its metadata, even when the last attempt failed.
pub(super) async fn latest(
    db: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    target: Option<&str>,
    with_inputs: bool,
) -> Result<Option<Run>, sqlx::Error> {
    let Some(spec) = projection(provider) else {
        return Ok(None);
    };
    // Every part put into the statement is a constant selected by the closed provider enum.
    let statement = format!(
        "SELECT started_at, finished_at, {} AND failure IS NULL AS complete,
                CASE WHEN $3 THEN receipt->'inputs' END AS inputs
         FROM {}_runs WHERE workspace_id = $1 AND {} = $2 ORDER BY id DESC LIMIT 1",
        spec.complete,
        provider.as_str(),
        spec.target
    );
    sqlx::query_as(sqlx::AssertSqlSafe(statement))
        .bind(workspace)
        .bind(target)
        .bind(with_inputs)
        .fetch_optional(db)
        .await
}

impl Run {
    pub(super) fn snapshot(
        self,
        provider: Provider,
        since: Option<DateTime<Utc>>,
    ) -> Option<Receipt> {
        if !self.complete
            || since.is_some_and(|changed| self.started_at < changed)
            || !super::fresh(self.finished_at)
        {
            return None;
        }
        let rows = project(provider, &projection(provider)?, self.inputs.as_ref()?)?;
        Some(Receipt {
            fetched_at: self.finished_at,
            rows,
        })
    }
}

fn project(provider: Provider, spec: &Projection, inputs: &Value) -> Option<Vec<ReviewIdentity>> {
    let data = match provider {
        Provider::Snowflake => &inputs["collection"],
        Provider::Anthropic | Provider::Doppler => &inputs["data"],
        _ => inputs,
    };
    if !data[spec.failure].is_null() || !inputs[spec.failure].is_null() {
        return None;
    }
    let entries = data[spec.list].as_array()?;
    let mut rows = Vec::new();
    for item in entries {
        if current(provider, item)? {
            rows.push(identity(provider, item)?);
        }
    }
    (!rows.is_empty()).then_some(rows)
}

// Filter before duplicate detection. Historical rows can reuse the same login.
fn current(provider: Provider, row: &Value) -> Option<bool> {
    use Provider::*;
    let state =
        |key: &str, expected: &str| Some(row[key].as_str()?.trim().eq_ignore_ascii_case(expected));
    Some(match provider {
        Snowflake => row["deletedOn"].is_null() && !row["disabled"].as_bool()?,
        Knowbe4 => row["archivedAt"].is_null() && state("status", "active")?,
        Jumpcloud => row["activated"].as_bool()? && !row["suspended"].as_bool()?,
        Onepassword => state("state", "active")?,
        Cloudflare => state("status", "accepted")?,
        Vercel => row["confirmed"].as_bool()?,
        Render => state("status", "active")?,
        MongodbAtlas => state("orgMembershipStatus", "active")?,
        Sentry => !row["pending"].as_bool()?,
        Notion => !row["bot"].as_bool()?,
        Zendesk => !row["suspended"].as_bool()?,
        _ => true,
    })
}

fn roles(provider: Provider, row: &Value) -> Option<Vec<String>> {
    let strings = |values: &Value| {
        values
            .as_array()?
            .iter()
            .map(|value| value.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
    };
    match provider {
        Provider::MongodbAtlas => strings(&row["orgRoles"]),
        Provider::Doppler => Some(vec![row["access"].as_str()?.to_owned()]),
        Provider::Supabase | Provider::Cloudflare => {
            let mut result = Vec::new();
            for role in row["roles"].as_array()? {
                let name = role["name"].as_str()?;
                if let Some(projects) = role["projects"].as_array().filter(|p| !p.is_empty()) {
                    for project in projects {
                        result.push(format!("{}: {name}", project["name"].as_str()?));
                    }
                } else {
                    result.push(name.to_owned());
                }
            }
            Some(result)
        }
        _ => Some(
            ["role", "teamRole", "workspaceRole", "memberRole"]
                .iter()
                .find_map(|key| row[*key].as_str().filter(|s| !s.trim().is_empty()))
                .map(str::to_owned)
                .into_iter()
                .collect(),
        ),
    }
}

/// Whether the account has a second factor, `None` when the system does not say. A second factor
/// that is off in the system says nothing about an account that signs in through another provider.
/// Zendesk's list does not say who does, so its own value stands.
fn mfa(provider: Provider, row: &Value) -> Option<bool> {
    let flag = |key: &str| row[key].as_bool();
    match provider {
        Provider::Zendesk => flag("twoFactor"),
        Provider::Sentry => flag("twoFactor").filter(|on| *on || flag("ssoLinked") == Some(false)),
        Provider::Doppler => flag("mfa").filter(|on| {
            *on || (flag("saml_sso") == Some(false) && flag("thirdparty_sso") == Some(false))
        }),
        _ => [
            "mfaEnabled",
            "twoFactorEnabled",
            "twoFactorAuthentication",
            "hasMfa",
        ]
        .into_iter()
        .find_map(flag),
    }
}

fn identity(provider: Provider, row: &Value) -> Option<ReviewIdentity> {
    let text = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| row[*key].as_str().filter(|s| !s.trim().is_empty()))
            .map(str::to_owned)
    };
    let subject = text(&["userId", "uid", "accountId", "uuid", "id"])
        .or_else(|| row["id"].as_i64().map(|id| id.to_string()))?;
    let email = text(&["userEmail", "email", "primaryEmail"]);
    let account = text(&["loginName", "username"])
        .or_else(|| email.clone())
        .unwrap_or_else(|| subject.clone());
    let email = email.or_else(|| account.contains('@').then(|| account.clone()));
    Some(ReviewIdentity {
        subject: Some(subject),
        account,
        email,
        display_name: text(&["displayName", "fullName", "name"]),
        roles: roles(provider, row)?,
        mfa: mfa(provider, row),
        ..Default::default()
    })
}
