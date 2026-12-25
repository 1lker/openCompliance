//! The approval example's audit populations: a few made-up people who joined and one who left in
//! the engagement's period, a population of the merged pull requests the example's GitHub
//! schedule read and one of the joiners, shared with the audit team, and a random draw the
//! external auditor made. Everything goes through the product's own routes, after the connector
//! results, so the pull request population has the schedule's run to read.

use std::error::Error;

use axum::{Router, http::Method};
use chrono::{NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, request, send, string},
};

/// Made-up people who joined the project in the engagement's period: name, team, day of
/// December 2026.
const JOINERS: [(&str, &str, u32); 5] = [
    ("Mara Lindqvist", "Web", 2),
    ("Tomasz Wierzba", "API", 4),
    ("Aiko Tanabe", "Docs", 7),
    ("Rafael Okonkwo", "Connectors", 9),
    ("Lena Brandt", "Web", 11),
];
/// The joiner who left again before the period ended, and the day.
const LEAVER: (usize, u32) = (1, 12);
/// The seed of the auditor's draw, so every example draws the same rows.
const SEED: &str = "example-december-2026";

/// The populations are complete once the engagement has one.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_engagement_populations WHERE workspace_id = $1)",
    )
    .bind(WORKSPACE)
    .fetch_one(pool)
    .await
}

fn december(day: u32) -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2026, 12, day)
}

pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
    reviewer: &Actor,
) -> Result<(), Box<dyn Error>> {
    let Some(engagement) = sqlx::query_scalar::<_, String>(
        "SELECT id FROM audit_engagements WHERE workspace_id = $1 ORDER BY created_at, id LIMIT 1",
    )
    .bind(WORKSPACE)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(());
    };
    let today = Utc::now().date_naive();
    let by = |actor: &Actor| json!({"workspaceId": WORKSPACE, "memberId": actor.member_id});
    let with = |actor: &Actor, extra: Value| {
        let mut body = by(actor);
        if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            body.extend(extra.clone());
        }
        body
    };

    // Only people whose day has come, so a population never lists a future joiner.
    let mut people = Vec::new();
    for (index, (name, team, day)) in JOINERS.iter().enumerate() {
        let Some(joined) = december(*day).filter(|joined| *joined < today) else {
            continue;
        };
        let person = send(
            app,
            operator,
            "/api/program/policy-audience/people",
            with(
                operator,
                json!({
                    "requestId": format!("example-person-{index}"),
                    "displayName": name, "department": team, "joinedOn": joined,
                    "email": format!("{}@example.com", name.to_lowercase().replace(' ', ".")),
                }),
            ),
        )
        .await?;
        people.push((index, string(&person["person"], "id")?.to_owned()));
    }
    if let (Some((_, leaver)), Some(left)) = (
        people.iter().find(|(index, _)| *index == LEAVER.0),
        december(LEAVER.1).filter(|left| *left < today),
    ) {
        send(
            app,
            operator,
            &format!("/api/program/policy-audience/people/{leaver}/leave"),
            with(
                operator,
                json!({"requestId": "example-person-left", "leftOn": left,
                       "reason": "Moved to another project"}),
            ),
        )
        .await?;
    }

    let populations = format!("/api/audit-engagements/{engagement}/populations");
    let listed = request(app, operator, Method::GET, &populations, None).await?;
    let mut shared = Vec::new();
    let sources = listed["sources"].as_array().cloned().unwrap_or_default();
    for source in sources {
        let kind = source["kind"].as_str().unwrap_or_default();
        let input = match kind {
            "github_merged_pull_requests" => {
                json!({"kind": kind, "repositoryId": source["repositoryId"]})
            }
            "people_joined" if !people.is_empty() => json!({"kind": kind}),
            _ => continue,
        };
        let generated = send(app, operator, &populations, with(operator, input)).await?;
        shared.push(string(&generated["population"], "id")?.to_owned());
    }
    for population in &shared {
        let released = send(
            app,
            operator,
            &format!("{populations}/{population}/release"),
            by(operator),
        )
        .await?;
        let rows = released["population"]["rowCount"].as_i64().unwrap_or(0);
        if rows > 1 {
            send(
                app,
                reviewer,
                &format!("{populations}/{population}/draws"),
                with(
                    reviewer,
                    json!({"method": "random", "size": 2, "seed": SEED}),
                ),
            )
            .await?;
        }
    }
    Ok(())
}
