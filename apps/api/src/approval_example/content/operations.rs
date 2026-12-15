//! Synthetic operating records for the fictional Larkfen Dispatch service.
//! Independent of document storage so the registers also work before it is configured.

use std::error::Error;

use axum::{Router, http::Method};
use serde_json::json;
use sqlx::PgPool;

use super::{
    Actor, WORKSPACE,
    program::{days_after, days_before, first_day, publish_policy, write},
    request, roster, send, string, templates,
};

const LAST_CHANGE: &str = "example-larkfen-mail";

pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM change_records WHERE workspace_id = $1
                        AND requester_member_id = $2 AND request_id = $3)",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .bind(LAST_CHANGE)
    .fetch_one(pool)
    .await
}

async fn policies(app: &Router, operator: &Actor) -> Result<(), Box<dyn Error>> {
    let library = request(app, operator, Method::GET, "/api/starter-controls", None).await?;
    for (entry, title, content) in [
        (
            "roles-and-responsibilities",
            "Security roles and escalation",
            "Larkfen Dispatch assigns a duty lead and a deputy each week. The duty lead records incidents and pages the deputy if a response is overdue. Operations reviews the rota each quarter.",
        ),
        (
            "change-management-policy",
            "Production change management",
            "Before changing Dispatch, record the affected system, test result and rollback plan. A second engineer must approve the change. After deployment, attach the monitoring results to the ticket.",
        ),
        (
            "vulnerability-management",
            "Vulnerability remediation",
            "Triage new findings each working day. Assign an owner, set the priority from exposure and impact, and verify fixes with a repeat scan before closing the record.",
        ),
        (
            "privacy-notices",
            "Privacy notice review",
            "The privacy lead checks the notice at signup and on invitations before each new use of contact data. Archive the prior wording and record where the new notice appears.",
        ),
    ] {
        let id = format!("example-larkfen-{entry}");
        let created = send(
            app,
            operator,
            "/api/program/policies",
            write(operator, &id, json!({"title": title, "content": content})),
        )
        .await?;
        let policy = string(&created["revision"], "policyId")?;
        templates::link(app, operator, &library, policy, entry, &id).await?;
        publish_policy(
            app,
            operator,
            policy,
            &id,
            "Reviewed against the Dispatch operating procedures.",
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
) -> Result<(), Box<dyn Error>> {
    let day = first_day(pool).await?;
    policies(app, operator).await?;
    let scope = send(app, operator, "/api/program/scope", write(operator, "example-larkfen-system", json!({
        "kind": "system", "name": "Larkfen Dispatch",
        "description": "Synthetic scheduling service for coordinating deliveries and sending route updates."
    }))).await?;
    let system = string(&scope["entry"], "id")?;

    for (key, title, description, severity, age) in [
        (
            "export",
            "Export links remain active after sign-out",
            "Shorten the lifetime of route downloads and revoke them when a session ends.",
            "high",
            3,
        ),
        (
            "worker",
            "Outdated image library in the label worker",
            "Update the worker image and rescan it before the next release.",
            "high",
            38,
        ),
        (
            "cache",
            "Dispatch receipts cached on shared tablets",
            "Clear locally cached receipts when the shift changes.",
            "medium",
            8,
        ),
    ] {
        send(app, operator, "/api/vulnerabilities", write(operator, &format!("example-larkfen-{key}"), json!({
            "source": "manual", "title": title, "description": description, "severity": severity,
            "foundAt": days_before(day, age)?, "ownerMemberId": operator.member_id,
        }))).await?;
    }

    for (key, title, description, severity, age) in [
        (
            "tablet",
            "Dispatch tablet missing after shift change",
            "The duty lead disabled the device and requested a remote wipe. Waiting for confirmation.",
            "high",
            2,
        ),
        (
            "mail",
            "Unexpected forwarding rule in the alerts mailbox",
            "The operations team flagged a new forwarding address during the morning handover.",
            "medium",
            1,
        ),
    ] {
        let incident = send(app, operator, "/api/incidents", write(operator, &format!("example-incident-{key}"), json!({
            "title": title, "description": description, "kind": "security", "severity": severity,
            "detectedAt": format!("{}T08:15:00Z", days_before(day, age)?),
            "ownerMemberId": operator.member_id, "affectedSystemIds": [system],
        }))).await?;
        if key == "tablet" {
            let id = string(&incident["incident"], "id")?;
            send(app, operator, &format!("/api/incidents/{id}/state"), write(operator, "example-tablet-investigation", json!({
                "state": "investigating", "reason": "Device access suspended. Checking the last sync and wipe receipt."
            }))).await?;
        }
    }

    send(app, operator, "/api/changes", json!({
        "requestId": "example-larkfen-session", "title": "Require a new sign-in at shift handover",
        "description": "End shared tablet sessions when the dispatcher changes.",
        "systemScopeEntryId": system, "category": "idp-and-sso-policies", "changeType": "normal",
        "plannedAt": format!("{}T10:00:00Z", days_after(day, 2)?),
        "riskImpactNote": "Active shifts may need to sign in again.",
        "testingNote": "Two consecutive shifts verified on a staging tablet.",
        "rollbackPlan": "Restore the previous session policy.", "linkedTicketRef": "DSP-214",
        "checklist": [true, true, true, false, false, false], "submit": true
    })).await?;
    send(app, operator, "/api/changes", json!({
        "requestId": LAST_CHANGE, "title": "Restrict forwarding from the alerts mailbox",
        "description": "Limit routing of delivery alerts to the duty team.",
        "systemScopeEntryId": system, "category": "saas-security-configuration", "changeType": "normal",
        "plannedAt": format!("{}T09:00:00Z", days_after(day, 5)?), "linkedTicketRef": "DSP-219"
    })).await?;
    Ok(())
}
