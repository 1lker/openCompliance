//! The approval example's GDPR records: the project's own records of processing and its GDPR
//! role, so the GDPR overview reads like a small open-source project's. Everything goes through
//! the product's own routes; the role is written last and marks the part complete, so an example
//! made before this part gets it on its next start.

use std::error::Error;

use axum::{Router, http::Method};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, request, send, string},
    roster,
};

/// The GDPR records are complete once the workspace has its GDPR role.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM gdpr_workspace_profiles WHERE workspace_id = $1)",
    )
    .bind(WORKSPACE)
    .fetch_one(pool)
    .await
}

struct Activity {
    request_id: &'static str,
    /// Reviewed when the example is made, or left for its first review.
    review: Option<&'static str>,
    body: fn() -> Value,
}

const ACTIVITIES: [Activity; 3] = [
    Activity {
        request_id: "example-processing-member-accounts",
        review: Some("Checked the categories and the retention against the sign-in settings."),
        body: || {
            json!({
                "name": "Workspace member accounts",
                "purpose": "Let project members sign in to the project's own Open Compliance workspace and record who did what.",
                "role": "controller",
                "legalBasis": "legitimate_interests",
                "legalBasisNotes": "Running the project's own compliance program needs to know who changed a record.",
                "categoriesOfDataSubjects": ["Project members", "External auditors"],
                "categoriesOfPersonalData": ["Name", "Email address", "Sign-in times"],
                "specialCategories": false,
                "largeScale": false,
                "recipients": ["Project maintainers"],
                "thirdCountryTransfers": "United States, for GitHub sign-in",
                "transferSafeguard": "EU Standard Contractual Clauses",
                "retentionPeriod": "While the member belongs to the workspace, then 90 days",
                "reviewIntervalDays": 365
            })
        },
    },
    Activity {
        request_id: "example-processing-security-reports",
        review: Some("Confirmed reports still arrive only through GitHub security advisories."),
        body: || {
            json!({
                "name": "Security vulnerability reports",
                "purpose": "Receive, fix and credit vulnerability reports sent under SECURITY.md.",
                "role": "controller",
                "legalBasis": "legitimate_interests",
                "categoriesOfDataSubjects": ["Security reporters"],
                "categoriesOfPersonalData": ["Name or handle", "Email address", "Report content"],
                "specialCategories": false,
                "largeScale": false,
                "recipients": ["Project maintainers"],
                "retentionPeriod": "Until the advisory is published, then kept with it",
                "reviewIntervalDays": 365
            })
        },
    },
    Activity {
        request_id: "example-processing-demo-visitors",
        review: None,
        body: || {
            json!({
                "name": "Public demo visitors",
                "purpose": "Serve the read-only public demo and keep its server logs to stop abuse.",
                "role": "controller",
                "categoriesOfDataSubjects": ["Demo visitors"],
                "categoriesOfPersonalData": ["IP address", "Browser and device details"],
                "specialCategories": false,
                "largeScale": false,
                "recipients": ["Hosting provider"],
                "reviewIntervalDays": 180
            })
        },
    },
];

pub(super) async fn seed(app: &Router, operator: &Actor) -> Result<(), Box<dyn Error>> {
    for activity in &ACTIVITIES {
        let mut body = (activity.body)();
        if let Some(fields) = body.as_object_mut() {
            fields.extend([
                ("workspaceId".to_owned(), json!(WORKSPACE)),
                ("memberId".to_owned(), json!(operator.member_id)),
                ("requestId".to_owned(), json!(activity.request_id)),
                ("ownerMemberId".to_owned(), json!(roster::OPERATOR)),
            ]);
        }
        let created = send(app, operator, "/api/processing-activities", body).await?;
        let Some(note) = activity.review else {
            continue;
        };
        let id = string(&created["activity"], "id")?;
        if created["activity"]["revision"] != json!(1) {
            continue;
        }
        send(
            app,
            operator,
            &format!("/api/processing-activities/{id}/reviews"),
            json!({
                "workspaceId": WORKSPACE,
                "memberId": operator.member_id,
                "requestId": format!("{}-review", activity.request_id),
                "expectedRevision": 1,
                "note": note
            }),
        )
        .await?;
    }
    request(
        app,
        operator,
        Method::PUT,
        "/api/gdpr/profile",
        Some(json!({
            "workspaceId": WORKSPACE,
            "memberId": operator.member_id,
            "role": "controller"
        })),
    )
    .await?;
    Ok(())
}
