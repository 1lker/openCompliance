//! Policies the example starts from the shipped starter templates, as an operator would through
//! "Start from template": the incident response policy with every placeholder filled in, linked
//! to its control, approved and in force; and the access control policy as a draft that still
//! has two placeholders, so submitting it shows the refusal that lists them.
//!
//! Written last through the product's own routes, with fixed request IDs, so an example database
//! seeded before templates recorded their origin gains these policies on its next start.

use std::{collections::HashMap, error::Error, io};

use axum::{Router, http::Method};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, request, send, string},
    roster,
};

const IN_FORCE: Started = Started {
    template: "incident-response-policy",
    request: "example-template-incident-response",
    control_entry: "incident-response",
    left_unfilled: &[],
};
const DRAFT: Started = Started {
    template: "access-control-policy",
    request: "example-template-access-control",
    control_entry: "access-control-rules",
    left_unfilled: &[
        "[Identity Provider Name]",
        "[Offboarding Revocation Target - set by the operator]",
    ],
};

/// One policy the example starts from a template.
struct Started {
    template: &'static str,
    request: &'static str,
    /// The starter control entry the policy is linked to, when the example adopted it.
    control_entry: &'static str,
    /// Placeholders the example leaves in the text.
    left_unfilled: &'static [&'static str],
}

/// What the example writes in place of each placeholder: facts about the Open Compliance project.
const FILLED: &[(&str, &str)] = &[
    ("[Organization Name]", "Open Compliance"),
    (
        "[Policy Owner Role - e.g., Chief Information Security Officer / Head of Security]",
        "Lead maintainer",
    ),
    (
        "[Policy Owner Role - e.g., Chief Information Security Officer / Head of Security and IT]",
        "Lead maintainer",
    ),
    (
        "[Approver Role - e.g., Chief Executive Officer / Chief Technology Officer]",
        "Project maintainers",
    ),
    (
        "[Approver Role - e.g., Chief Technology Officer / Executive Leadership]",
        "Project maintainers",
    ),
    ("[Effective Date]", "the date this revision is published"),
    ("[Review Interval - set by the operator]", "every 12 months"),
    (
        "[Program Scope Reference]",
        "the scope recorded in Open Compliance: the repository, the API and web app, and the public demo",
    ),
    (
        "[Incident Commander Role - e.g., Head of Security / On-Call Incident Lead]",
        "Maintainer on duty",
    ),
    ("[Approver Role]", "Project maintainers"),
    ("[Legal / Privacy Role]", "Lead maintainer"),
    ("[Communications / Support Role]", "Maintainer on duty"),
    (
        "[Incident Reporting Channel]",
        "GitHub private vulnerability reporting on the repository",
    ),
    (
        "[Internal Incident Reporting Channel / Email / Pager]",
        "the maintainers' private chat",
    ),
    (
        "[External Security Contact Email]",
        "the security contact in SECURITY.md",
    ),
    (
        "[Severity Matrix - e.g., Sev-1 Critical through Sev-4 Low, definitions set by the operator]",
        "Sev-1 (data exposed or the service down) to Sev-4 (no user impact)",
    ),
    (
        "[Response Target Times by Severity - set by the operator]",
        "Sev-1 within 4 hours, Sev-2 within 1 day, Sev-3 and Sev-4 within 5 working days",
    ),
    (
        "[Incident Exercise Cadence - set by the operator]",
        "once a year",
    ),
    (
        "[Executive Escalation Target - set by the operator]",
        "1 hour for a Sev-1 incident",
    ),
    (
        "[Post-Incident Review Target - set by the operator]",
        "10 working days",
    ),
    ("[Policy Owner Role]", "Lead maintainer"),
    ("[IT / Identity Admin Role]", "Lead maintainer"),
    ("[HR Role]", "Lead maintainer"),
    (
        "[Credential Review Cadence - set by the operator]",
        "every 6 months",
    ),
    (
        "[Standard Access Review Cadence - set by the operator]",
        "every quarter",
    ),
    (
        "[Privileged Access Review Cadence - set by the operator]",
        "every month",
    ),
    (
        "[Access Revocation Remediation Target - set by the operator]",
        "2 working days",
    ),
];

/// Complete once the draft, the last policy written, exists.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM program_policies
                        WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3)",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .bind(DRAFT.request)
    .fetch_one(pool)
    .await
}

pub(super) async fn seed(app: &Router, operator: &Actor) -> Result<(), Box<dyn Error>> {
    let catalog = request(
        app,
        operator,
        Method::GET,
        "/api/program/policies/templates",
        None,
    )
    .await?;
    let library = request(app, operator, Method::GET, "/api/starter-controls", None).await?;
    let filled: HashMap<&str, &str> = FILLED.iter().copied().collect();

    let in_force = start(app, operator, &catalog, &library, &filled, &IN_FORCE).await?;
    let revision = format!("/api/program/policies/{in_force}/revisions/1");
    send(
        app,
        operator,
        &format!("{revision}/review"),
        write(
            operator,
            &format!("{}-review", IN_FORCE.request),
            json!({
                "decision": "approved",
                "reason": "Adapted from the starter template for the project's maintainers.",
                "singleOperator": true,
            }),
        ),
    )
    .await?;
    send(
        app,
        operator,
        &format!("{revision}/publish"),
        write(
            operator,
            &format!("{}-publication", IN_FORCE.request),
            json!({}),
        ),
    )
    .await?;
    start(app, operator, &catalog, &library, &filled, &DRAFT).await?;
    Ok(())
}

/// Creates the policy from its template with the example's values and links it to its adopted
/// control. Returns the policy ID.
async fn start(
    app: &Router,
    operator: &Actor,
    catalog: &Value,
    library: &Value,
    filled: &HashMap<&str, &str>,
    started: &Started,
) -> Result<String, Box<dyn Error>> {
    let template = catalog["templates"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|template| template["id"] == started.template)
        .ok_or_else(|| io::Error::other(format!("{} is not shipped", started.template)))?;
    let mut content = string(template, "content")?.to_owned();
    for placeholder in template["placeholders"].as_array().into_iter().flatten() {
        let placeholder = placeholder.as_str().unwrap_or_default();
        if started.left_unfilled.contains(&placeholder) {
            continue;
        }
        let value = filled.get(placeholder).ok_or_else(|| {
            io::Error::other(format!(
                "{}: no example value for {placeholder}",
                started.template
            ))
        })?;
        content = content.replace(placeholder, value);
    }
    let created = send(
        app,
        operator,
        "/api/program/policies",
        write(
            operator,
            started.request,
            json!({
                "title": template["title"],
                "content": content,
                "template": { "id": started.template, "version": template["version"] },
            }),
        ),
    )
    .await?;
    let policy = string(&created["revision"], "policyId")?.to_owned();
    let control = library["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry["id"] == started.control_entry)
        .and_then(|entry| entry["controlId"].as_str());
    if let Some(control) = control {
        let linked = request(
            app,
            operator,
            Method::GET,
            &format!("/api/program/policies/{policy}/controls"),
            None,
        )
        .await?;
        let already = linked["links"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|link| link["controlId"] == control);
        if !already {
            send(
                app,
                operator,
                &format!("/api/program/policies/{policy}/controls"),
                write(
                    operator,
                    &format!("{}-link", started.request),
                    json!({ "controlIds": [control] }),
                ),
            )
            .await?;
        }
    }
    Ok(policy)
}

fn write(actor: &Actor, request_id: &str, extra: Value) -> Value {
    let mut body = json!({
        "workspaceId": WORKSPACE, "memberId": actor.member_id, "requestId": request_id,
    });
    if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
        body.extend(extra);
    }
    body
}
