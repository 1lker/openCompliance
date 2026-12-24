//! What the example's Trust Center says: the project's name, what it is, and its frameworks. SOC 2
//! with its Security, Availability and Confidentiality parts, ISO/IEC 27001 and GDPR are all in
//! progress, and none names a document that would prove more. The two further SOC 2 parts are
//! activated here and mapped to controls the example already has.

use std::error::Error;

use axum::{Router, http::Method};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::program_content::FRAMEWORK as SOC2;
use super::{
    WORKSPACE,
    content::{Actor, request, send, string},
};

/// The further SOC 2 parts, with the request that activates each.
const PARTS: [(&str, &str); 2] = [
    (
        "aicpa-soc2-availability",
        "example-framework-activation-soc2-availability",
    ),
    (
        "aicpa-soc2-confidentiality",
        "example-framework-activation-soc2-confidentiality",
    ),
];

/// The frameworks the example follows. A framework outside this list gets no status here.
const FRAMEWORKS: [&str; 5] = [SOC2, PARTS[0].0, PARTS[1].0, "iso-iec-27001", "eu-gdpr"];
/// The heading of a Trust Center nobody named yet.
const UNNAMED: &str = "Trust Center";
const TITLE: &str = "Open Compliance";
const SUMMARY: &str = "Open Compliance is an open-source, self-hosted workspace for controls, \
     evidence and audits. This is the Trust Center of its example workspace: the records behind it \
     are examples.";

/// The part is complete once the Trust Center shows its frameworks or states a status of any, or
/// once its settings were saved after the last further SOC 2 part was switched on or off. So a
/// choice the operator made, before or after, is never replaced.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM trust_center_settings settings
             WHERE settings.workspace_id = $1 AND (
                 settings.frameworks_enabled
                 OR EXISTS (SELECT 1 FROM trust_center_frameworks framework
                            WHERE framework.workspace_id = settings.workspace_id)
                 OR EXISTS (SELECT 1 FROM framework_pack_activations activation
                            JOIN framework_packs pack
                              ON (pack.workspace_id, pack.id)
                                 = (activation.workspace_id, activation.pack_id)
                            WHERE activation.workspace_id = settings.workspace_id
                              AND pack.origin = 'shipped' AND pack.framework = $2
                              AND activation.recorded_at < settings.updated_at)))",
    )
    .bind(WORKSPACE)
    .bind(PARTS[PARTS.len() - 1].0)
    .fetch_one(pool)
    .await
}

/// Whether someone switched the framework on or off themselves, or switched the example's SOC 2
/// off. An interrupted start's own activation does not count.
async fn chosen(pool: &PgPool, framework: &str, request_id: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM framework_pack_activations activation
             JOIN framework_packs pack
               ON (pack.workspace_id, pack.id) = (activation.workspace_id, activation.pack_id)
             WHERE activation.workspace_id = $1 AND pack.origin = 'shipped'
               AND pack.framework = $2 AND activation.request_id <> $3)
         OR COALESCE((
             SELECT NOT activation.active FROM framework_pack_activations activation
             JOIN framework_packs pack
               ON (pack.workspace_id, pack.id) = (activation.workspace_id, activation.pack_id)
             WHERE activation.workspace_id = $1 AND pack.origin = 'shipped'
               AND pack.framework = $4
             ORDER BY activation.id DESC LIMIT 1), true)",
    )
    .bind(WORKSPACE)
    .bind(framework)
    .bind(request_id)
    .bind(SOC2)
    .fetch_one(pool)
    .await
}

/// Maps the example's controls to the framework's requirements, as the starter library offers.
async fn map_controls(
    app: &Router,
    operator: &Actor,
    framework: &str,
) -> Result<(), Box<dyn Error>> {
    let library = request(app, operator, Method::GET, "/api/starter-controls", None).await?;
    for update in library["mappingUpdates"].as_array().into_iter().flatten() {
        let control = string(update, "controlId")?;
        for requirement in update["requirements"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|requirement| requirement["framework"] == framework)
        {
            let identifier = string(requirement, "identifier")?;
            let key = identifier.to_lowercase().replace('.', "-");
            send(
                app,
                operator,
                &format!("/api/framework-packs/shipped/{framework}/2017/mappings"),
                json!({
                    "workspaceId": WORKSPACE, "memberId": operator.member_id,
                    "requestId": format!("example-mapping-{key}-{control}"),
                    "requirementIdentifier": identifier, "controlId": control,
                }),
            )
            .await?;
        }
    }
    Ok(())
}

pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
) -> Result<(), Box<dyn Error>> {
    for (framework, request_id) in PARTS {
        if chosen(pool, framework, request_id).await? {
            continue;
        }
        send(
            app,
            operator,
            &format!("/api/framework-packs/shipped/{framework}/2017/activation"),
            json!({
                "workspaceId": WORKSPACE, "memberId": operator.member_id,
                "requestId": request_id, "active": true,
            }),
        )
        .await?;
        map_controls(app, operator, framework).await?;
    }
    let trust_center = request(app, operator, Method::GET, "/api/trust-center", None).await?;
    let settings = &trust_center["settings"];
    // A name or summary someone already chose stays.
    let title = if settings["title"] == UNNAMED {
        json!(TITLE)
    } else {
        settings["title"].clone()
    };
    let summary = if settings["summary"].is_null() {
        json!(SUMMARY)
    } else {
        settings["summary"].clone()
    };
    let frameworks: Vec<Value> = trust_center["frameworks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|framework| {
            framework["origin"] == "shipped"
                && FRAMEWORKS
                    .iter()
                    .any(|name| framework["framework"] == *name)
        })
        .map(|framework| json!({"packId": framework["packId"], "status": "in_progress"}))
        .collect();
    request(
        app,
        operator,
        Method::PUT,
        "/api/trust-center/settings",
        Some(json!({
            "workspaceId": WORKSPACE, "memberId": operator.member_id,
            "title": title, "summary": summary,
            "expectedUpdatedAt": settings["updatedAt"],
            "subprocessorsEnabled": settings["subprocessorsEnabled"],
            "frameworksEnabled": true, "frameworks": frameworks,
        })),
    )
    .await?;
    Ok(())
}
