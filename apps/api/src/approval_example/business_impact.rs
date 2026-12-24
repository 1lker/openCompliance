//! The example's business impact analysis: four processes with the assets and vendors they need,
//! and one restore exercise that missed the recovery time of the first. Every name is synthetic.

use std::{error::Error, io};

use axum::{Router, http::Method};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, request, send, string},
    program::{days_after, days_before, first_day, write},
    roster,
};

struct Process {
    key: &'static str,
    title: &'static str,
    level: &'static str,
    impact: &'static str,
    workaround: Option<&'static str>,
    tolerable: i32,
    recovery_time: Option<i32>,
    recovery_point: Option<i32>,
    assets: &'static [&'static str],
    vendors: &'static [&'static str],
}

const HOUR: i32 = 60;
const DAY: i32 = 24 * HOUR;

/// Written least urgent first, so the marker of a complete seed is the most urgent process.
const PROCESSES: [Process; 4] = [
    Process {
        key: "demo",
        title: "Public demo",
        level: "low",
        impact: "Visitors cannot try the product. No customer is affected.",
        workaround: None,
        tolerable: 7 * DAY,
        recovery_time: Some(2 * DAY),
        recovery_point: Some(7 * DAY),
        assets: &["Public demo VM"],
        vendors: &["Oracle Cloud Infrastructure"],
    },
    Process {
        key: "releases",
        title: "Publishing releases",
        level: "medium",
        impact: "Security fixes reach installations late.",
        workaround: Some("Build the image on a maintainer's laptop and publish its digest."),
        tolerable: 5 * DAY,
        recovery_time: None,
        recovery_point: None,
        assets: &["Container image registry"],
        vendors: &["GitHub"],
    },
    Process {
        key: "billing",
        title: "Customer billing",
        level: "high",
        impact: "Invoices go out late and payments cannot be matched to orders.",
        workaround: Some("Finance sends the largest invoices by hand from the last export."),
        tolerable: 3 * DAY,
        recovery_time: Some(DAY),
        recovery_point: Some(HOUR),
        assets: &["Billing database", "billing-export"],
        vendors: &[],
    },
    Process {
        key: "dispatch",
        title: "Dispatching deliveries",
        level: "critical",
        impact: "Drivers get no new stops, and deliveries due the same day are missed.",
        workaround: Some("The duty lead reads out stops by phone from the printed morning list."),
        tolerable: 4 * HOUR,
        recovery_time: Some(2 * HOUR),
        recovery_point: Some(15),
        assets: &["API worker", "Orders"],
        vendors: &[],
    },
];

const EXERCISE: &str = "example-impact-exercise";

pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM incident_exercises WHERE workspace_id = $1
                        AND process_record_id IS NOT NULL)",
    )
    .bind(WORKSPACE)
    .fetch_one(pool)
    .await
}

/// The IDs of the workspace's records named `names` in `table`.
async fn ids(pool: &PgPool, sql: &'static str, names: &[&str]) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(sql)
        .bind(WORKSPACE)
        .bind(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .fetch_all(pool)
        .await
}

pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
) -> Result<(), Box<dyn Error>> {
    let day = first_day(pool).await?;
    let mut dispatch = None;
    for process in &PROCESSES {
        let assets = ids(
            pool,
            "SELECT id::text FROM assets WHERE workspace_id = $1 AND name = ANY($2) ORDER BY id",
            process.assets,
        )
        .await?;
        let vendors = ids(
            pool,
            "SELECT vendor_id::text FROM vendor_current WHERE workspace_id = $1 AND name = ANY($2)
             ORDER BY vendor_id",
            process.vendors,
        )
        .await?;
        let saved = send(
            app,
            operator,
            "/api/governance",
            write(
                operator,
                &format!("example-impact-{}", process.key),
                json!({
                    "kind": "process", "title": process.title,
                    "ownerMemberId": roster::OPERATOR, "linkedIds": assets,
                    "targets": { "vendors": vendors },
                    "details": {
                        "status": "active", "lastReviewed": day, "nextReview": days_after(day, 180)?,
                        "impactLevel": process.level, "impact": process.impact,
                        "tolerableMinutes": process.tolerable,
                        "recoveryTimeMinutes": process.recovery_time,
                        "recoveryPointMinutes": process.recovery_point,
                        "workaround": process.workaround,
                    },
                }),
            ),
        )
        .await?;
        dispatch = Some(string(&saved, "id")?.to_owned());
    }
    let dispatch = dispatch.ok_or_else(|| io::Error::other("the example has no process"))?;
    exercise(app, operator, &dispatch, &days_before(day, 6)?.to_string()).await
}

/// A restore exercise of the most urgent process that took longer than its target allows.
async fn exercise(
    app: &Router,
    operator: &Actor,
    process: &str,
    held_on: &str,
) -> Result<(), Box<dyn Error>> {
    let started = format!("{held_on}T09:00:00Z");
    let incident = send(
        app,
        operator,
        "/api/incidents",
        write(
            operator,
            EXERCISE,
            json!({
                "title": "Restore of the orders database",
                "description": "The orders database is restored from last night's backup on a new server.",
                "kind": "security", "isExercise": true, "severity": "low",
                "detectedAt": started, "ownerMemberId": roster::OPERATOR,
            }),
        ),
    )
    .await?;
    let id = string(&incident["incident"], "id")?;
    let body: Value = write(
        operator,
        &format!("{EXERCISE}-record"),
        json!({
            "exerciseType": "technical_restore", "processId": process,
            "scenario": "The orders database is lost and Dispatch has to run from a restored copy.",
            "participants": ["Duty lead", "Platform engineer"],
            "startedAt": started, "endedAt": format!("{held_on}T11:40:00Z"),
            "rtoTargetMinutes": 2 * HOUR, "rtoMeasuredMinutes": 2 * HOUR + 40,
            "rpoTargetMinutes": 15, "rpoMeasuredMinutes": 10,
            "restoredSummary": "Orders and stops of the last 30 days.",
            "expectedUpdatedAt": incident["incident"]["updatedAt"],
        }),
    );
    request(
        app,
        operator,
        Method::PUT,
        &format!("/api/incidents/{id}/exercise"),
        Some(body),
    )
    .await?;
    Ok(())
}
