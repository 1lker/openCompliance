//! Who holds a role in the projects, for access reviews and the list of accounts. It reads the allow
//! policies the checks already read: of each project and, where an organization is connected, of the
//! organization and its folders.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::{StreamExt, TryStreamExt};
use open_compliance_connectors::ReviewIdentity;
use sqlx::PgPool;

use super::{
    Config, Scope, auth,
    collect::{allow_policy, projects_leaving_out},
    exclusions::{self, Exclusion},
    schedule,
    source::{Fetch, Google},
};

/// The pools whose members are people of an outside identity provider:
/// https://docs.cloud.google.com/iam/docs/principal-identifiers
const WORKFORCE_POOLS: &str = "//iam.googleapis.com/locations/global/workforcePools/";

/// How many policies are read at the same time, as many as Okta's reader asks for: one after another, a
/// few hundred projects would take longer than an access review waits for a system.
const POLICIES_AT_ONCE: usize = 6;

/// Every user the allow policies name, and each group or domain, whose members Google Cloud does not
/// list. `None` when a policy could not be read, an error when our own database could not.
pub async fn review_accounts(
    config: &Config,
    pool: &PgPool,
) -> Result<Option<Vec<ReviewIdentity>>, sqlx::Error> {
    let left_out = exclusions::standing(&mut *pool.acquire().await?, config).await?;
    let Ok(client) = schedule::client() else {
        return Ok(None);
    };
    let Ok(tokens) = auth::tokens(&client, &config.credentials).await else {
        return Ok(None);
    };
    Ok(accounts(&Google::new(client, tokens), &config.scope, &left_out).await)
}

/// [`review_accounts`] through `fetch`.
pub async fn accounts(
    fetch: &impl Fetch,
    scope: &Scope,
    left_out: &[Exclusion],
) -> Option<Vec<ReviewIdentity>> {
    let listed = projects_leaving_out(fetch, scope, left_out).await;
    if !listed.gaps.is_empty() {
        return None;
    }
    let is_left_out = |resource: &String| left_out.iter().any(|item| item.resource == *resource);
    // The organization and its folders count also without a project to read: their roles stand. What is
    // left out stays unread, with everything in it.
    let folders = listed
        .folders
        .iter()
        .filter(|folder| !is_left_out(&folder.resource) && !folder.above.iter().any(is_left_out))
        .map(|folder| folder.resource.clone());
    let organization = match scope {
        Scope::Organization(id) => Some(format!("organizations/{id}")),
        Scope::Projects(_) => None,
    };
    let projects = listed
        .projects
        .iter()
        .map(|project| format!("projects/{}", project.id));
    let resources: BTreeSet<String> = projects.chain(folders).chain(organization).collect();
    let mut holders = BTreeMap::<Holder, BTreeSet<String>>::new();
    let reads: Vec<_> = resources
        .iter()
        .map(|resource| allow_policy(fetch, resource))
        .collect();
    let policies: Vec<_> = futures_util::stream::iter(reads)
        .buffered(POLICIES_AT_ONCE)
        .try_collect()
        .await
        .ok()?;
    for policy in &policies {
        // A policy without bindings leaves the field out.
        for binding in policy["bindings"].as_array().into_iter().flatten() {
            let role = binding["role"].as_str()?;
            for member in binding["members"].as_array().into_iter().flatten() {
                if let Some(holder) = holder(member.as_str()?) {
                    holders.entry(holder).or_default().insert(role.to_owned());
                }
            }
        }
    }
    Some(
        holders
            .into_iter()
            .map(|(holder, roles)| ReviewIdentity {
                email: match &holder {
                    Holder::User(login) | Holder::Workforce(_, login) if login.contains('@') => {
                        Some(login.clone())
                    }
                    _ => None,
                },
                members_unnamed: matches!(holder, Holder::Several(_)),
                account: match holder {
                    Holder::User(name) | Holder::Several(name) => name,
                    Holder::Workforce(pool, subject) => format!("{pool}/{subject}"),
                },
                roles: roles.into_iter().collect(),
                ..Default::default()
            })
            .collect(),
    )
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Holder {
    User(String),
    /// A workforce pool and the subject in it. Two pools may give two people the same subject.
    Workforce(String, String),
    /// A group or domain, as the policy writes it.
    Several(String),
}

/// Whom a policy member names: nobody for a service account, a workload or a deleted account, and
/// nobody in particular for the public.
fn holder(member: &str) -> Option<Holder> {
    let (kind, name) = member.split_once(':')?;
    match kind {
        "user" => Some(Holder::User(name.to_lowercase())),
        "group" | "domain" => Some(Holder::Several(member.to_lowercase())),
        "principal" => name
            .strip_prefix(WORKFORCE_POOLS)?
            .split_once("/subject/")
            .map(|(pool, subject)| Holder::Workforce(pool.to_owned(), subject.to_owned())),
        "principalSet" if name.starts_with(WORKFORCE_POOLS) => {
            Some(Holder::Several(member.to_owned()))
        }
        _ => None,
    }
}

/// What tells the projects `config` reads from others: an account the next list lacks lost its access
/// only when both lists cover the same ones. An organization comes first, then what is left out of it.
pub async fn scope(db: &mut sqlx::PgConnection, config: &Config) -> Result<String, sqlx::Error> {
    Ok(match &config.scope {
        Scope::Projects(ids) => ids.join(","),
        Scope::Organization(organization) => {
            let left_out = exclusions::standing(db, config).await?;
            std::iter::once(format!("organizations/{organization}"))
                .chain(left_out.into_iter().map(|item| item.resource))
                .collect::<Vec<_>>()
                .join(",")
        }
    })
}
