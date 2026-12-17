//! Read the last collection for the current target. Never search backwards for
//! a successful run and never interpret check outcomes or HR matches as access.
use super::{Provider, ReviewIdentity};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;
use std::collections::BTreeMap;

pub struct Receipt {
    pub fetched_at: DateTime<Utc>,
    pub rows: Vec<ReviewIdentity>,
}

struct Projection {
    target: Option<&'static str>,
    list: &'static str,
    failure: &'static str,
}

fn projection(provider: Provider) -> Option<Projection> {
    use Provider::*;
    let (target, list, failure) = match provider {
        Supabase | Vercel | Cloudflare | Netlify => (Some("target"), "members", "membersError"),
        Jumpcloud => (Some("org_id"), "users", "usersError"),
        Render => (Some("target_id"), "members", "membersError"),
        Heroku => (Some("target_id"), "teamMembers", "teamMembersErrors"),
        MongodbAtlas => (Some("target_id"), "orgUsers", "orgUsersError"),
        Bitbucket => (Some("bb_workspace"), "members", "membersFailure"),
        Onepassword => (Some("account_id"), "users", "usersError"),
        Knowbe4 => (Some("base_url"), "users", "sourceError"),
        Pagerduty => (Some("target_id"), "users", "usersError"),
        Snowflake => (Some("account"), "users", "usersError"),
        Rippling => (None, "workers", "workersError"),
        Bamboohr => (Some("subdomain"), "employees", "employeesError"),
        Deel => (None, "people", "peopleError"),
        _ => return None,
    };
    Some(Projection {
        target,
        list,
        failure,
    })
}

pub fn supported(provider: Provider) -> bool {
    projection(provider).is_some()
}

pub async fn latest(
    db: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    target: Option<&str>,
    since: Option<DateTime<Utc>>,
) -> Result<Option<Receipt>, sqlx::Error> {
    let Some(spec) = projection(provider) else {
        return Ok(None);
    };
    // All SQL identifiers come from the closed provider enum and the projection above.
    let filter = spec
        .target
        .map(|key| format!("AND {key} = $2"))
        .unwrap_or_default();
    let statement = format!(
        "SELECT started_at, finished_at, complete AND failure IS NULL, receipt->'inputs'
         FROM {}_runs WHERE workspace_id = $1 {filter} ORDER BY id DESC LIMIT 1",
        provider.as_str()
    );
    let mut query = sqlx::query_as::<_, (DateTime<Utc>, DateTime<Utc>, bool, Option<Value>)>(
        sqlx::AssertSqlSafe(statement),
    )
    .bind(workspace);
    if spec.target.is_some() {
        query = query.bind(target);
    }
    let Some((started, fetched_at, true, Some(inputs))) = query.fetch_optional(db).await? else {
        return Ok(None);
    };
    if since.is_some_and(|changed| started < changed) {
        return Ok(None);
    }
    Ok(project(provider, &spec, &inputs).map(|rows| Receipt { fetched_at, rows }))
}

fn project(provider: Provider, spec: &Projection, inputs: &Value) -> Option<Vec<ReviewIdentity>> {
    let data = if provider == Provider::Snowflake {
        &inputs["collection"]
    } else {
        inputs
    };
    if provider == Provider::Heroku {
        return heroku(data);
    }
    if !data[spec.failure].is_null() {
        return None;
    }
    let entries = data[spec.list].as_array()?;
    if entries.is_empty() {
        return None;
    }
    entries.iter().map(identity).collect()
}

fn identity(row: &Value) -> Option<ReviewIdentity> {
    let text = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| row[*key].as_str().filter(|s| !s.trim().is_empty()))
            .map(str::to_owned)
    };
    let subject = text(&["userId", "uid", "accountId", "uuid", "id"])
        .or_else(|| row["id"].as_i64().map(|id| id.to_string()))?;
    let email = text(&["userEmail", "email", "primaryEmail", "workEmail"]);
    let account = text(&["loginName", "username"])
        .or_else(|| email.clone())
        .unwrap_or_else(|| subject.clone());
    let email = email.or_else(|| account.contains('@').then(|| account.clone()));
    Some(ReviewIdentity {
        subject: Some(subject),
        account,
        email,
        display_name: text(&["displayName", "fullName", "name"]),
        roles: text(&["role", "teamRole", "workspaceRole", "memberRole"])
            .into_iter()
            .collect(),
        mfa: [
            "mfaEnabled",
            "twoFactorEnabled",
            "twoFactorAuthentication",
            "hasMfa",
        ]
        .iter()
        .find_map(|key| row[*key].as_bool()),
        ..Default::default()
    })
}

fn heroku(data: &Value) -> Option<Vec<ReviewIdentity>> {
    let mut users = BTreeMap::<String, ReviewIdentity>::new();
    for key in ["enterpriseMembers", "teamMembers"] {
        if data[format!("{key}Errors")]
            .as_object()
            .is_some_and(|e| !e.is_empty())
        {
            return None;
        }
        for (group, members) in data[key].as_object()? {
            for member in members.as_array()? {
                let mut row = identity(member)?;
                let user = users.entry(row.account.clone()).or_insert_with(|| {
                    row.roles.clear();
                    row
                });
                let role = member["memberRole"].as_str().unwrap_or("member");
                user.roles.push(format!("{group}: {role}"));
            }
        }
    }
    (!users.is_empty()).then(|| users.into_values().collect())
}
