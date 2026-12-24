//! The approval example's compliance program: SOC 2 active with the starter set adopted,
//! program scope, two treated risks, check evidence on the change approval control, reviewer
//! dispositions with an answered follow-up, a recorded penetration test report, an applicability
//! statement, an overdue access review and an open evidence request. Written through the
//! product's own routes, like the role content, so every invariant and activity event applies.
//!
//! The example database persists and invites the same actions the program makes, so each step
//! treats what the workspace already holds as done: an activation, an adopted or revised
//! control, a recorded report or a resolved follow-up from earlier use is kept as it is.

use std::{collections::HashMap, error::Error, io};

use axum::{Router, http::Method};
use chrono::{Days, NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;

use super::{
    WORKSPACE,
    content::{Actor, request, send, string, upload},
    program_content::{self as text, Risk, ScopeEntry},
    roster,
};
use crate::{AppState, control_register::TODAY_UTC, evidence_store};

/// The program is complete once its last write, the evidence request, exists.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM control_evidence_requests
                        WHERE workspace_id = $1 AND requested_by_member_id = $2 AND request_id = $3)",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .bind(text::EVIDENCE_REQUEST)
    .fetch_one(pool)
    .await
}

pub(super) async fn seed(
    app: &Router,
    state: &AppState,
    operator: &Actor,
    reviewer: &Actor,
    tester: &Actor,
) -> Result<(), Box<dyn Error>> {
    let pack = format!(
        "/api/framework-packs/shipped/{}/{}",
        text::FRAMEWORK,
        text::EDITION
    );
    send(
        app,
        operator,
        &format!("{pack}/activation"),
        write(
            operator,
            text::ACTIVATION_REQUEST,
            json!({ "active": true }),
        ),
    )
    .await?;
    for (framework, edition, request_id) in text::MORE_FRAMEWORKS {
        send(
            app,
            operator,
            &format!("/api/framework-packs/shipped/{framework}/{edition}/activation"),
            write(operator, request_id, json!({ "active": true })),
        )
        .await?;
    }
    let first_day = first_day(&state.pool).await?;
    let controls = adopt(app, operator).await?;
    let change_control = control(&controls, text::CHANGE_APPROVAL_ENTRY)?;
    let change_revision = current_revision(app, operator, change_control).await?;
    let access_control = control(&controls, text::ACCESS_REVIEW_ENTRY)?;
    let access_revision = overdue_review(app, operator, access_control, first_day).await?;

    let service = scope_entry(app, operator, &text::SERVICE).await?;
    let production = scope_entry(app, operator, &text::PRODUCTION).await?;
    let entity = scope_entry(app, operator, &text::ENTITY).await?;
    let repository = scope_entry(app, operator, &text::REPOSITORY).await?;
    risk(
        app,
        operator,
        &text::UNAPPROVED_CHANGE,
        &[&repository, &service],
        (change_control, change_revision),
    )
    .await?;
    risk(
        app,
        operator,
        &text::DEPARTED_ACCESS,
        &[&repository, &production],
        (access_control, access_revision),
    )
    .await?;
    let mut risk_ids = Vec::new();
    for (risk_text, scope, entry) in [
        (
            &text::SUPPLY_CHAIN,
            [&repository, &service],
            "software-supply-chain-integrity",
        ),
        (
            &text::KEY_PERSON,
            [&entity, &repository],
            "key-person-and-break-glass-continuity",
        ),
        (
            &text::DEMO_EXPOSURE,
            [&production, &service],
            "environment-separation",
        ),
    ] {
        let treatment = control(&controls, entry)?;
        let revision = current_revision(app, operator, treatment).await?;
        risk_ids.push(risk(app, operator, risk_text, &scope, (treatment, revision)).await?);
    }
    for (request, title, source, requirement, linked) in [
        (
            "gov-access",
            "Review production access",
            "Customer security addendum §4.2",
            "Review privileged accounts quarterly and retain the signed access list for one year.",
            access_control,
        ),
        (
            "gov-change",
            "Approve production changes",
            "Hosting agreement §7",
            "Require an independent approval before deploying changes to customer environments.",
            change_control,
        ),
        (
            "gov-privacy",
            "Restrict access to personal data",
            "GDPR Article 32",
            "Limit access to personal data to authorized staff and regularly verify access rights.",
            access_control,
        ),
    ] {
        send(
            app,
            operator,
            "/api/governance",
            write(
                operator,
                request,
                json!({
                    "kind": "obligation", "title": title, "source": source,
                    "requirement": requirement, "ownerMemberId": roster::OPERATOR,
                    "linkedIds": [linked], "targets":{"risks":[risk_ids[0]]},
                    "details":{"status":"active","lastReviewed":first_day,
                        "nextReview":first_day + Days::new(if request=="gov-change"{14}else{90}),
                        "obligationKind":if request=="gov-privacy"{"regulatory"}else{"contractual"},
                        "owedTo":if request=="gov-privacy"{"People whose data we process"}else{"Service customers"}},
                }),
            ),
        )
        .await?;
    }
    for (request, title, provider, purpose, data, category, risk) in [
        (
            "gov-code",
            "Code review assistant",
            "GitHub",
            "Flag possible regressions for a human reviewer before merge.",
            "Pull request descriptions and source code changes",
            "Limited",
            &risk_ids[0],
        ),
        (
            "gov-docs",
            "Runbook search",
            "Internal",
            "Find recovery procedures for the on-call engineer.",
            "Approved runbooks and service names",
            "Minimal",
            &risk_ids[1],
        ),
        (
            "gov-support",
            "Support ticket triage",
            "Azure OpenAI",
            "Suggest a queue and priority for incoming support requests.",
            "Redacted ticket subjects and message bodies",
            "Under review",
            &risk_ids[2],
        ),
    ] {
        send(
            app,
            operator,
            "/api/governance",
            write(
                operator,
                request,
                json!({
                    "kind": "ai_system", "title": title, "provider": provider,
                    "purpose": purpose, "dataUsed": data, "riskCategory": if category=="Under review"{"not_assessed".to_owned()}else{category.to_lowercase()},
                    "targets":{"controls":[access_control]},
                    "details":{"status":"in_use","lastReviewed":first_day,"nextReview":first_day + Days::new(60),
                        "organisationRole":"deployer","model":title,"personalData":request=="gov-support",
                        "affectedPeople":if request=="gov-support"{"Customers and support agents"}else{"Engineers"},
                        "riskReason":match request{"gov-support"=>"The support team is evaluating misrouted tickets.","gov-code"=>"A reviewer checks proposed changes before merge.",_=>"Search is limited to approved internal documents."},
                        "oversight":"The assigned team checks each suggestion and can dismiss it."},
                    "ownerMemberId": roster::OPERATOR, "linkedIds": [risk],
                }),
            ),
        )
        .await?;
    }
    vendors(app, operator, first_day).await?;
    responsibilities(app, operator).await?;
    disclosure_policy(app, operator).await?;
    for entry in [&repository, &service, &production, &entity] {
        send(
            app,
            operator,
            &format!("/api/controls/{change_control}/scope-links"),
            json!({
                "workspaceId": WORKSPACE, "memberId": operator.member_id,
                "scopeEntryId": entry, "expectedRevision": change_revision,
            }),
        )
        .await?;
    }

    let engagement_id = engagement_feedback(
        app,
        state,
        operator,
        reviewer,
        (change_control, change_revision),
    )
    .await?;
    finding_report(app, state, tester, first_day).await?;
    applicability_statement(app, operator, &controls).await?;
    governance(
        app,
        state,
        operator,
        &engagement_id,
        (change_control, access_control),
        &[&service, &production, &entity, &repository],
        first_day,
    )
    .await?;

    // Evidence requests may not be due before today, so this one is due on the day the program
    // is completed, normally its first day, and is overdue from the next.
    let today: NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(&state.pool)
        .await?;
    seed_dsrs(app, state, operator, &service, today).await?;
    send(
        app,
        operator,
        &format!("/api/controls/{change_control}/evidence-requests"),
        json!({
            "workspaceId": WORKSPACE, "memberId": operator.member_id,
            "requestId": text::EVIDENCE_REQUEST, "assigneeMemberId": roster::OPERATOR,
            "dueOn": today, "prompt": text::EVIDENCE_REQUEST_PROMPT,
            "expectedRevision": change_revision,
        }),
    )
    .await?;
    Ok(())
}

pub(super) fn write(actor: &Actor, request_id: &str, extra: Value) -> Value {
    let mut body = json!({
        "workspaceId": WORKSPACE, "memberId": actor.member_id, "requestId": request_id,
    });
    if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
        body.extend(extra);
    }
    body
}

/// The document is complete once the access review control holds its pin.
pub(super) async fn document_seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM control_document_pins
                        WHERE workspace_id = $1 AND pinned_by_member_id = $2 AND request_id = $3)",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .bind(text::DOCUMENT_PIN_REQUEST)
    .fetch_one(pool)
    .await
}

/// Uploads the access review register and pins its first version to the access review
/// control's current revision. Needs private document storage.
pub(super) async fn seed_document(
    app: &Router,
    state: &AppState,
    operator: &Actor,
) -> Result<(), Box<dyn Error>> {
    let first_day = first_day(&state.pool).await?;
    let library = request(app, operator, Method::GET, "/api/starter-controls", None).await?;
    let control = library["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry["id"] == text::ACCESS_REVIEW_ENTRY)
        .and_then(|entry| entry["controlId"].as_str())
        .ok_or_else(|| io::Error::other("the access review control was not adopted"))?;
    let items = request(
        app,
        operator,
        Method::GET,
        &format!("/api/controls/{control}/evidence-items"),
        None,
    )
    .await?;
    let record_item = items["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|item| item["libraryItemId"] == "access-review/access-review-records")
        .and_then(|item| item["id"].as_str());

    let bytes = text::DOCUMENT_CONTENT.as_bytes();
    let mut location = Url::parse(text::DOCUMENT_UPLOAD_URL)?;
    location
        .query_pairs_mut()
        .append_pair("workspaceId", WORKSPACE)
        .append_pair("memberId", operator.member_id)
        .append_pair("requestId", text::DOCUMENT_REQUEST)
        .append_pair("title", text::DOCUMENT_TITLE)
        .append_pair("classification", text::DOCUMENT_CLASSIFICATION)
        .append_pair("ownerMemberId", roster::OPERATOR)
        .append_pair("fileName", text::DOCUMENT_FILE_NAME)
        .append_pair(
            "sha256",
            &format!("sha256:{}", evidence_store::sha256(bytes)),
        );
    let uploaded = upload(
        app,
        operator,
        &format!(
            "{}?{}",
            location.path(),
            location.query().unwrap_or_default()
        ),
        text::DOCUMENT_CONTENT_TYPE,
        bytes.to_vec(),
    )
    .await?;
    if let Some(item_id) = record_item {
        send(
            app,
            operator,
            &format!("/api/controls/{control}/evidence-items/{item_id}/documents"),
            write(
                operator,
                text::DOCUMENT_PIN_REQUEST,
                json!({
                    "documentId": string(&uploaded["document"], "id")?,
                    "version": uploaded["version"]["version"],
                    "evidenceOn": first_day,
                }),
            ),
        )
        .await?;
    } else {
        let revision = current_revision(app, operator, control).await?;
        send(
            app,
            operator,
            &format!("/api/controls/{control}/document-pins"),
            write(
                operator,
                text::DOCUMENT_PIN_REQUEST,
                json!({
                    "documentId": string(&uploaded["document"], "id")?,
                    "version": uploaded["version"]["version"],
                    "evidenceOn": first_day,
                    "expectedRevision": revision,
                }),
            ),
        )
        .await?;
    }
    Ok(())
}

/// The example's clock: the UTC day its framework was first activated, by the example or by the
/// operator before it, on the database clock. Dates in the program count from this day, so a
/// restart repeats the same requests.
pub(super) async fn first_day(pool: &PgPool) -> Result<NaiveDate, Box<dyn Error>> {
    let day: Option<NaiveDate> = sqlx::query_scalar(
        "SELECT (min(activation.recorded_at) AT TIME ZONE 'UTC')::date
         FROM framework_pack_activations activation
         JOIN framework_packs pack ON (pack.workspace_id, pack.id) = (activation.workspace_id, activation.pack_id)
         WHERE activation.workspace_id = $1 AND pack.origin = 'shipped'
           AND pack.framework = $2 AND pack.edition = $3",
    )
    .bind(WORKSPACE)
    .bind(text::FRAMEWORK)
    .bind(text::EDITION)
    .fetch_one(pool)
    .await?;
    day.ok_or_else(|| io::Error::other("the example framework was never activated").into())
}

/// The control's revisions, as the revision history lists them.
async fn revisions(
    app: &Router,
    operator: &Actor,
    control: &str,
) -> Result<Vec<Value>, Box<dyn Error>> {
    let history = request(
        app,
        operator,
        Method::GET,
        &format!("/api/controls/{control}/revisions"),
        None,
    )
    .await?;
    Ok(history["revisions"].as_array().cloned().unwrap_or_default())
}

fn latest(revisions: &[Value]) -> Result<i64, io::Error> {
    revisions
        .iter()
        .filter_map(|revision| revision["revision"].as_i64())
        .max()
        .ok_or_else(|| io::Error::other("the control has no revision"))
}

/// The control's latest revision.
async fn current_revision(
    app: &Router,
    operator: &Actor,
    control: &str,
) -> Result<i64, Box<dyn Error>> {
    Ok(latest(&revisions(app, operator, control).await?)?)
}

pub(super) fn days_before(day: NaiveDate, days: u64) -> Result<NaiveDate, io::Error> {
    day.checked_sub_days(Days::new(days))
        .ok_or_else(|| io::Error::other("the example program date is out of range"))
}

pub(super) fn days_after(day: NaiveDate, days: u64) -> Result<NaiveDate, io::Error> {
    day.checked_add_days(Days::new(days))
        .ok_or_else(|| io::Error::other("the example program date is out of range"))
}

/// Adopts every starter entry the framework maps to that is not adopted yet, owned by the
/// operator, and returns the control of each adopted entry.
async fn adopt(app: &Router, operator: &Actor) -> Result<HashMap<String, String>, Box<dyn Error>> {
    let library = request(app, operator, Method::GET, "/api/starter-controls", None).await?;
    let packs: Vec<(&str, &str)> = std::iter::once((text::FRAMEWORK, text::EDITION))
        .chain(
            text::MORE_FRAMEWORKS
                .iter()
                .map(|(framework, edition, _)| (*framework, *edition)),
        )
        .collect();
    let mapped = |entry: &&Value| {
        entry["mappings"].as_array().is_some_and(|mappings| {
            mappings.iter().any(|mapping| {
                packs.iter().any(|(framework, edition)| {
                    mapping["framework"] == *framework && mapping["edition"] == *edition
                })
            })
        })
    };
    let entries: Vec<&str> = library["entries"]
        .as_array()
        .ok_or_else(|| io::Error::other("the starter library has no entries"))?
        .iter()
        .filter(mapped)
        .filter(|entry| entry["controlId"].is_null())
        .filter_map(|entry| entry["id"].as_str())
        .collect();
    if !entries.is_empty() {
        send(
            app,
            operator,
            "/api/starter-controls/adoptions",
            write(
                operator,
                text::ADOPTION_REQUEST,
                json!({
                    "libraryVersion": library["version"],
                    "packs": packs
                        .iter()
                        .map(|(framework, edition)| json!({ "framework": framework, "edition": edition }))
                        .collect::<Vec<_>>(),
                    "entryIds": entries,
                    "ownerMemberId": roster::OPERATOR,
                }),
            ),
        )
        .await?;
    }
    let adopted = request(app, operator, Method::GET, "/api/starter-controls", None).await?;
    Ok(adopted["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            Some((
                entry["id"].as_str()?.to_owned(),
                entry["controlId"].as_str()?.to_owned(),
            ))
        })
        .collect())
}

/// Revises the control's original definition so its next review falls before the program's
/// first day, and returns its revision. A control that already has a later revision, made by
/// the operator or by an earlier start, is left as it is.
async fn overdue_review(
    app: &Router,
    operator: &Actor,
    control: &str,
    first_day: NaiveDate,
) -> Result<i64, Box<dyn Error>> {
    let history = revisions(app, operator, control).await?;
    let current = latest(&history)?;
    if current > 1 {
        return Ok(current);
    }
    let original = history
        .iter()
        .find(|revision| revision["revision"] == 1)
        .ok_or_else(|| io::Error::other("the adopted control has no first revision"))?;
    let definition: serde_json::Map<String, Value> = text::DEFINITION_FIELDS
        .into_iter()
        .map(|field| (field.to_owned(), original[field].clone()))
        .collect();
    let mut body = write(
        operator,
        text::OVERDUE_REVIEW_REQUEST,
        Value::Object(definition),
    );
    body["nextReviewOn"] = json!(days_before(first_day, text::REVIEW_OVERDUE_DAYS)?);
    body["expectedRevision"] = json!(1);
    let revised = send(
        app,
        operator,
        &format!("/api/controls/{control}/revisions"),
        body,
    )
    .await?;
    revised["control"]["revision"]
        .as_i64()
        .ok_or_else(|| io::Error::other("the revised control has no revision").into())
}

fn control<'a>(controls: &'a HashMap<String, String>, entry: &str) -> Result<&'a str, io::Error> {
    controls
        .get(entry)
        .map(String::as_str)
        .ok_or_else(|| io::Error::other(format!("the starter entry {entry} was not adopted")))
}

async fn scope_entry(
    app: &Router,
    operator: &Actor,
    entry: &ScopeEntry,
) -> Result<String, Box<dyn Error>> {
    let created = send(
        app,
        operator,
        "/api/program/scope",
        write(
            operator,
            entry.request_id,
            json!({ "kind": entry.kind, "name": entry.name, "description": entry.description }),
        ),
    )
    .await?;
    Ok(string(&created["entry"], "id")?.to_owned())
}

async fn risk(
    app: &Router,
    operator: &Actor,
    risk: &Risk,
    scope: &[&String],
    (treatment_control, control_revision): (&str, i64),
) -> Result<String, Box<dyn Error>> {
    let mut body = write(operator, risk.request_id, text::risk_body(risk));
    body["ownerMemberId"] = json!(roster::OPERATOR);
    body["scopeEntryIds"] = json!(scope);
    body["nextReviewOn"] = json!(Utc::now().date_naive() + Days::new(risk.review_in_days));
    let created = send(app, operator, "/api/program/risks", body).await?;
    let id = string(&created["risk"], "id")?;
    send(
        app,
        operator,
        &format!("/api/program/risks/{id}/treatment-controls"),
        json!({
            "workspaceId": WORKSPACE, "memberId": operator.member_id,
            "controlId": treatment_control, "controlRevision": control_revision,
            "expectedRiskRevision": 1,
        }),
    )
    .await?;
    Ok(id.to_owned())
}

/// The vendors the project relies on, each from the starter vendor catalog and owned by the
/// operator.
async fn vendors(
    app: &Router,
    operator: &Actor,
    first_day: NaiveDate,
) -> Result<(), Box<dyn Error>> {
    let answer = |yes: bool| if yes { "yes" } else { "no" };
    for vendor in &text::VENDORS {
        let created = send(
            app,
            operator,
            "/api/vendors",
            write(
                operator,
                vendor.request_id,
                json!({
                    "catalogVendorId": vendor.catalog_id,
                    "name": vendor.name,
                    "service": vendor.service,
                    "ownerMemberId": roster::OPERATOR,
                    "dataShared": vendor.data_shared,
                    "processingRole": vendor.processing_role,
                    "country": "United States",
                    "website": vendor.website,
                    "dpaUrl": vendor.dpa_url,
                }),
            ),
        )
        .await?;
        let id = string(&created["vendor"], "id")?.to_owned();
        let tiered = send(
            app,
            operator,
            &format!("/api/vendors/{id}/tier"),
            write(
                operator,
                &format!("{}-tier", vendor.request_id),
                json!({
                    "expectedRevision": created["vendor"]["revision"],
                    "answers": {
                        "system_access": answer(vendor.system_access),
                        "service_dependency": answer(vendor.service_dependency),
                    },
                }),
            ),
        )
        .await?;
        let approved = send(
            app,
            operator,
            &format!("/api/vendors/{id}/approval"),
            write(
                operator,
                &format!("{}-approval", vendor.request_id),
                json!({
                    "expectedRevision": tiered["vendor"]["revision"],
                    "approvedOn": days_before(first_day, 60)?,
                }),
            ),
        )
        .await?;
        send(
            app,
            operator,
            &format!("/api/vendors/{id}/use"),
            write(
                operator,
                &format!("{}-use", vendor.request_id),
                json!({ "expectedRevision": approved["vendor"]["revision"] }),
            ),
        )
        .await?;
    }
    Ok(())
}

/// Names who is accountable for each part of the program: ilker runs the program, security and
/// infrastructure, Caner holds people operations, and privacy was handed from ilker to Caner,
/// so the history shows a handover. A responsibility already past the revision a step writes is
/// left as the workspace holds it.
async fn responsibilities(app: &Router, operator: &Actor) -> Result<(), Box<dyn Error>> {
    let listed = request(
        app,
        operator,
        Method::GET,
        "/api/program/responsibilities",
        None,
    )
    .await?;
    let steps: [(&str, &str, i64, &str); 6] = [
        (
            "program",
            roster::OPERATOR,
            0,
            "example-responsibility-program",
        ),
        (
            "information_security",
            roster::OPERATOR,
            0,
            "example-responsibility-information-security",
        ),
        (
            "infrastructure",
            roster::OPERATOR,
            0,
            "example-responsibility-infrastructure",
        ),
        (
            "people_operations",
            roster::PARTICIPANT,
            0,
            "example-responsibility-people-operations",
        ),
        (
            "privacy",
            roster::OPERATOR,
            0,
            "example-responsibility-privacy",
        ),
        (
            "privacy",
            roster::PARTICIPANT,
            1,
            "example-responsibility-privacy-handover",
        ),
    ];
    for (key, holder, revision, request_id) in steps {
        let Some(current) = listed["responsibilities"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|item| item["key"] == key)
        else {
            return Err(io::Error::other(format!("responsibility {key} is not listed")).into());
        };
        if current["revision"].as_i64().unwrap_or_default() > revision {
            continue;
        }
        request(
            app,
            operator,
            Method::PUT,
            &format!("/api/program/responsibilities/{key}"),
            Some(json!({
                "workspaceId": WORKSPACE, "memberId": operator.member_id,
                "requestId": request_id, "expectedRevision": revision,
                "name": current["name"], "description": current["description"],
                "holderMemberId": holder,
            })),
        )
        .await?;
    }
    Ok(())
}

/// The vulnerability disclosure policy from SECURITY.md, reviewed and published.
async fn disclosure_policy(app: &Router, operator: &Actor) -> Result<(), Box<dyn Error>> {
    let (title, content, request) = text::DISCLOSURE_POLICY;
    let created = send(
        app,
        operator,
        "/api/program/policies",
        write(
            operator,
            request,
            json!({ "title": title, "content": content }),
        ),
    )
    .await?;
    let policy = string(&created["revision"], "policyId")?;
    publish_policy(
        app,
        operator,
        policy,
        request,
        "Matches SECURITY.md in the repository.",
    )
    .await
}

pub(super) async fn publish_policy(
    app: &Router,
    operator: &Actor,
    policy: &str,
    request: &str,
    reason: &str,
) -> Result<(), Box<dyn Error>> {
    let revision = format!("/api/program/policies/{policy}/revisions/1");
    send(
        app,
        operator,
        &format!("{revision}/review"),
        write(
            operator,
            &format!("{request}-review"),
            json!({
                "decision": "approved",
                "reason": reason,
                "singleOperator": true,
            }),
        ),
    )
    .await?;
    send(
        app,
        operator,
        &format!("{revision}/publish"),
        write(operator, &format!("{request}-publication"), json!({})),
    )
    .await?;
    Ok(())
}

/// Pins every engagement check to the change approval control, records the reviewer's
/// disposition on each check without an open follow-up, and answers the follow-up. A check the
/// reviewer already decided and a follow-up already answered or resolved are left as they are.
async fn engagement_feedback(
    app: &Router,
    state: &AppState,
    operator: &Actor,
    reviewer: &Actor,
    (change_control, change_revision): (&str, i64),
) -> Result<String, Box<dyn Error>> {
    let (engagement, follow_up, follow_up_check) = sqlx::query_as::<_, (String, String, String)>(
        "SELECT e.id, f.id::text, f.check_id FROM audit_engagements e
         JOIN audit_engagement_feedback f
           ON (f.workspace_id, f.engagement_id) = (e.workspace_id, e.id)
          AND f.author_member_id = $3 AND f.request_id = $4
         WHERE e.workspace_id = $1 AND e.created_by_member_id = $2 AND e.request_id = $5",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .bind(roster::REVIEWER)
    .bind(text::FOLLOW_UP_REQUEST)
    .bind(text::ENGAGEMENT_REQUEST)
    .fetch_one(&state.pool)
    .await?;
    let decided: Vec<String> = sqlx::query_scalar(
        "SELECT check_id FROM audit_engagement_feedback
         WHERE workspace_id = $1 AND engagement_id = $2 AND kind = 'disposition'
           AND check_id IS NOT NULL",
    )
    .bind(WORKSPACE)
    .bind(&engagement)
    .fetch_all(&state.pool)
    .await?;
    let detail = request(
        app,
        reviewer,
        Method::GET,
        &format!("/api/audit-engagements/{engagement}"),
        None,
    )
    .await?;
    let mut selections: Vec<&Value> = detail["selections"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|selection| selection["kind"] == "check")
        .collect();
    selections.sort_by_key(|selection| selection["checkId"].as_str());
    let feedback = format!("/api/audit-engagements/{engagement}/feedback");
    let mut follow_up_selection: Option<&Value> = None;
    for (position, selection) in selections.into_iter().enumerate() {
        let check = string(selection, "checkId")?;
        send(
            app,
            operator,
            &format!("/api/controls/{change_control}/evidence-links"),
            json!({
                "workspaceId": WORKSPACE, "memberId": operator.member_id, "checkId": check,
                "evidenceRevisionDigest": string(selection, "evidenceRevisionDigest")?,
                "expectedRevision": change_revision,
            }),
        )
        .await?;
        if check == follow_up_check {
            follow_up_selection = Some(selection);
            continue;
        }
        if decided.iter().any(|decided| decided == check) {
            continue;
        }
        let recorded = request(
            app,
            operator,
            Method::GET,
            &format!("/api/checks/{check}"),
            None,
        )
        .await?;
        let (disposition, rationale) = match string(&recorded["check"], "status")? {
            "passed" => ("accepted", text::ACCEPTED_RATIONALE),
            "failed" => ("exception_noted", text::EXCEPTION_RATIONALE),
            "insufficient_evidence" => ("follow_up_requested", text::FOLLOW_UP_RATIONALE),
            _ => continue,
        };
        send(
            app,
            reviewer,
            &feedback,
            write(
                reviewer,
                &format!("{}-{position}", text::DISPOSITION_REQUEST),
                json!({
                    "action": "disposition", "selection": selection,
                    "disposition": disposition, "rationale": rationale,
                }),
            ),
        )
        .await?;
    }
    let handled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_engagement_feedback
                        WHERE workspace_id = $1 AND engagement_id = $2
                          AND follow_up_id = $3::bigint AND kind IN ('response', 'resolution'))",
    )
    .bind(WORKSPACE)
    .bind(&engagement)
    .bind(&follow_up)
    .fetch_one(&state.pool)
    .await?;
    if !handled {
        if let Some(selection) = follow_up_selection
            && !decided.iter().any(|decided| decided == &follow_up_check)
        {
            let recorded = request(
                app,
                operator,
                Method::GET,
                &format!("/api/checks/{follow_up_check}"),
                None,
            )
            .await?;
            if string(&recorded["check"], "status")? == "failed" {
                send(
                    app,
                    reviewer,
                    &feedback,
                    write(
                        reviewer,
                        text::EXCEPTION_DISPOSITION_REQUEST,
                        json!({
                            "action": "disposition", "selection": selection,
                            "disposition": "exception_noted", "rationale": text::EXCEPTION_RATIONALE,
                        }),
                    ),
                )
                .await?;
            }
        }
        send(
            app,
            operator,
            &feedback,
            write(
                operator,
                text::FOLLOW_UP_ANSWER_REQUEST,
                json!({ "action": "response", "followUpId": follow_up, "note": text::FOLLOW_UP_ANSWER }),
            ),
        )
        .await?;
    }
    Ok(engagement)
}

/// The tester's original report on the example finding, unless the finding has a report already.
async fn finding_report(
    app: &Router,
    state: &AppState,
    tester: &Actor,
    first_day: NaiveDate,
) -> Result<(), Box<dyn Error>> {
    let (finding, reported): (String, bool) = sqlx::query_as(
        "SELECT finding.id, EXISTS (SELECT 1 FROM external_finding_reports report
                                    WHERE (report.workspace_id, report.finding_id) = (finding.workspace_id, finding.id))
         FROM external_findings finding
         WHERE finding.workspace_id = $1 AND finding.created_by_member_id = $2 AND finding.request_id = $3",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .bind(text::FINDING_REQUEST)
    .fetch_one(&state.pool)
    .await?;
    if reported {
        return Ok(());
    }
    send(
        app,
        tester,
        &format!("/api/external-findings/{finding}/reports"),
        write(
            tester,
            text::REPORT_REQUEST,
            json!({
                "assessedOn": days_before(first_day, text::REPORT_ASSESSED_DAYS)?,
                "documentReference": text::REPORT_REFERENCE,
                "documentDigest": format!(
                    "sha256:{}",
                    evidence_store::sha256(text::REPORT_DIGEST_SOURCE.as_bytes())
                ),
                "outcome": "finding_confirmed",
                "summary": text::REPORT_SUMMARY,
            }),
        ),
    )
    .await?;
    Ok(())
}

/// One statement over a few of the adopted controls, each at its current revision, so the
/// Applicability view has content.
async fn applicability_statement(
    app: &Router,
    operator: &Actor,
    controls: &HashMap<String, String>,
) -> Result<(), Box<dyn Error>> {
    let mut entries = Vec::with_capacity(text::APPLICABILITY_ENTRIES.len());
    for authored in text::APPLICABILITY_ENTRIES {
        let control = control(controls, authored.entry)?;
        entries.push(json!({
            "controlId": control,
            "controlRevision": current_revision(app, operator, control).await?,
            "rationale": authored.rationale,
            "implementationStatus": authored.status,
        }));
    }
    send(
        app,
        operator,
        "/api/program/applicability-statements",
        write(
            operator,
            text::APPLICABILITY_REQUEST,
            json!({ "title": text::APPLICABILITY_TITLE, "entries": entries }),
        ),
    )
    .await?;
    Ok(())
}

/// Seeds example ISO 27001 clause 9.2/9.3/10.2 governance records: one completed
/// internal audit with a finding, one planned internal audit, one overdue corrective action linked
/// to that finding, one completed management review listing both, one overdue draft management
/// review, and pins the completed audit, completed review and corrective action to the example
/// engagement when it is still changeable.
async fn governance(
    app: &Router,
    state: &AppState,
    operator: &Actor,
    engagement_id: &str,
    (change_control, access_control): (&str, &str),
    scope: &[&String],
    first_day: NaiveDate,
) -> Result<(), Box<dyn Error>> {
    let name = |member: &str| roster::find(member).map_or("", |member| member.display_name);
    let (operator_name, maintainer_name) = (name(roster::OPERATOR), name(roster::PARTICIPANT));
    let completed_audit = send(
        app,
        operator,
        "/api/internal-audits",
        write(
            operator,
            text::COMPLETED_AUDIT_REQUEST,
            json!({
                "title": "Annual change and access internal audit",
                "scope": "Pull request approvals into main and the quarterly review of who can write to the repository, the image registry and the demo server.",
                "criteria": "ISO/IEC 27001:2022 clauses 9.2, A.8.32 and A.5.18",
                "frameworkCodes": ["iso-iec-27001:2022"],
                "scopeEntryIds": [&scope[3], &scope[0]],
                "plannedDate": days_before(first_day, 21)?,
                "status": "completed",
                "auditorName": "Example external auditor",
                "auditorAffiliation": "Example assurance firm",
                "independenceNote": "The auditor neither writes, reviews nor merges changes to the project and owns none of its controls.",
                "auditedControlIds": [change_control, access_control],
                "testingGuardrails": "Read-only: pull request and review history through the GitHub API, and the access review register.",
                "auditDate": days_before(first_day, 18)?,
                "areasCovered": "Code owner approvals of pull requests merged into main, Dependabot merges, and the quarterly access review.",
                "evidenceReviewed": "Change approval checks for pull requests #720, #712 and #532, CODEOWNERS, the draft rulesets and the access review register.",
                "summary": "Code owner reviews work for contributor pull requests, but one Dependabot bump merged without a review and the quarterly access review missed its date."
            }),
        ),
    )
    .await?;
    let completed_audit_id = string(&completed_audit["audit"], "id")?.to_owned();

    let finding = send(
        app,
        operator,
        &format!("/api/internal-audits/{completed_audit_id}/findings"),
        write(
            operator,
            text::COMPLETED_AUDIT_FINDING_REQUEST,
            json!({
                "grade": "minor_nonconformity",
                "title": "Quarterly access review completed after its scheduled date",
                "description": "The Q4 review of repository and server access was signed off after its due date.",
                "controlId": access_control,
                "clauseRef": "A.5.18"
            }),
        ),
    )
    .await?;
    let finding_id = finding["audit"]["findings"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row["id"].as_str())
        .ok_or_else(|| io::Error::other("seeded internal audit finding has no id"))?
        .to_owned();

    send(
        app,
        operator,
        "/api/internal-audits",
        write(
            operator,
            text::PLANNED_AUDIT_REQUEST,
            json!({
                "title": "Hosting and supplier internal audit",
                "scope": "The public demo on Oracle Cloud, DNS on Vercel, the GHCR image and the vendors the project relies on.",
                "criteria": "ISO/IEC 27001:2022 clauses 9.2 and A.5.19",
                "frameworkCodes": ["iso-iec-27001:2022"],
                "scopeEntryIds": [&scope[1], &scope[2]],
                "plannedDate": days_after(first_day, 45)?,
                "status": "planned",
                "auditorName": "Example external auditor",
                "auditorAffiliation": "Example assurance firm",
                "independenceNote": "The auditor runs none of the project's infrastructure and owns none of its controls.",
                "auditedControlIds": [access_control]
            }),
        ),
    )
    .await?;

    let nonconformity = send(
        app,
        operator,
        "/api/nonconformities",
        write(
            operator,
            text::OVERDUE_NONCONFORMITY_REQUEST,
            json!({
                "sourceKind": "internal_audit",
                "internalAuditId": &completed_audit_id,
                "internalAuditFindingId": &finding_id,
                "controlId": access_control,
                "title": "Automate quarterly access review reminders",
                "description": "The quarterly access review missed its completion date during the internal audit period.",
                "correction": "Reviewed the repository collaborators and the OpenComplianceAdmins group right away; no access had to be removed.",
                "rootCause": "The review relied on a maintainer remembering it; nothing reminded or escalated.",
                "correctiveAction": "Use a recurring evidence request for the access review, with a reminder 14 days before it is due.",
                "severity": "high",
                "ownerMemberId": roster::OPERATOR,
                "discoveredOn": days_before(first_day, 40)?
            }),
        ),
    )
    .await?;
    let nonconformity_id = string(&nonconformity["nonconformity"], "id")?.to_owned();

    let completed_review = send(
        app,
        operator,
        "/api/management-reviews",
        write(
            operator,
            text::COMPLETED_REVIEW_REQUEST,
            json!({
                "title": "Q3 project security review",
                "reviewDate": days_before(first_day, 14)?,
                "attendees": [
                    { "memberId": roster::OPERATOR, "name": operator_name, "roleTitle": "Project lead" },
                    { "memberId": roster::PARTICIPANT, "name": maintainer_name, "roleTitle": "Maintainer" }
                ],
                "inputs": [
                    { "key": "prior_actions", "status": "addressed", "summary": "All actions from the previous review are done." },
                    { "key": "context_and_scope_changes", "status": "addressed", "summary": "New in scope: the public demo on Oracle Cloud and the one-step cloud installs for GCP, AWS and Oracle." },
                    { "key": "performance_and_control_health", "status": "addressed", "summary": "Change approval checks run on every merge; the quarterly access review is overdue." },
                    { "key": "incidents_and_exercises", "status": "addressed", "summary": "No security incidents and no vulnerability reports in the period." },
                    { "key": "audit_results_and_nonconformities", "status": "addressed", "summary": "The internal audit found one minor nonconformity (the late access review), tracked as a corrective action." },
                    { "key": "risk_assessment_and_exceptions", "status": "addressed", "summary": "Five risks treated; the main one is changes merged without review before the main branch ruleset was enforced." },
                    { "key": "supplier_security", "status": "addressed", "summary": "GitHub, Oracle Cloud, Vercel and Linear are in the vendor register; only GitHub holds personal data (contributor accounts)." },
                    { "key": "stakeholder_feedback_and_improvement", "status": "addressed", "summary": "Contributors asked for a clear security policy and signed releases; both are now in place." }
                ],
                "decisions": [
                    { "category": "continual_improvement", "summary": "Automate the quarterly access review reminder before the next review." },
                    { "category": "isms_changes", "summary": "Apply the main branch ruleset as soon as the repository is public." },
                    { "category": "resource_allocation", "summary": "Keep the public demo on Always Free resources only, with demo data." },
                    { "category": "general", "summary": "Hold the next review after the corrective action is verified." }
                ],
                "summary": "The maintainers reviewed the internal audit, the corrective action, the risks and the plan to open-source the repository.",
                "internalAuditIds": [&completed_audit_id],
                "nonconformityIds": [&nonconformity_id]
            }),
        ),
    )
    .await?;
    let completed_review_id = string(&completed_review["review"], "id")?.to_owned();

    send(
        app,
        operator,
        &format!("/api/management-reviews/{completed_review_id}/actions"),
        write(
            operator,
            text::COMPLETED_REVIEW_ACTION_REQUEST,
            json!({
                "title": "Verify the access review reminder works",
                "description": "Confirm the recurring evidence request reminds the owner before the next quarterly access review.",
                "ownerMemberId": roster::OPERATOR,
                "dueOn": days_after(first_day, 21)?
            }),
        ),
    )
    .await?;

    if completed_review["review"]["status"] != "completed" {
        send(
            app,
            operator,
            &format!("/api/management-reviews/{completed_review_id}/complete"),
            write(
                operator,
                text::COMPLETED_REVIEW_COMPLETE_REQUEST,
                json!({ "expectedRevision": 2 }),
            ),
        )
        .await?;
    }

    send(
        app,
        operator,
        "/api/management-reviews",
        write(
            operator,
            text::OVERDUE_REVIEW_DRAFT_REQUEST,
            json!({
                "title": "Q4 project security review",
                "reviewDate": days_before(first_day, 5)?,
                "attendees": [
                    { "memberId": roster::OPERATOR, "name": operator_name, "roleTitle": "Project lead" }
                ],
                "inputs": [
                    { "key": "prior_actions", "status": "addressed", "summary": "The access review reminder is still being set up." },
                    { "key": "audit_results_and_nonconformities", "status": "addressed", "summary": "The access review corrective action is still open." },
                    { "key": "risk_assessment_and_exceptions", "status": "addressed", "summary": "No new critical risks; going public raises the volume of outside pull requests." }
                ],
                "internalAuditIds": [&completed_audit_id],
                "nonconformityIds": [&nonconformity_id]
            }),
        ),
    )
    .await?;

    let changeable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_engagements
                        WHERE workspace_id = $1 AND id = $2
                          AND revoked_at IS NULL AND completed_at IS NULL)",
    )
    .bind(WORKSPACE)
    .bind(engagement_id)
    .fetch_one(&state.pool)
    .await?;
    if changeable {
        send(
            app,
            operator,
            &format!("/api/audit-engagements/{engagement_id}/evidence"),
            json!({
                "workspaceId": WORKSPACE,
                "memberId": operator.member_id,
                "internalAuditIds": [&completed_audit_id],
                "managementReviewIds": [&completed_review_id],
                "nonconformityIds": [&nonconformity_id]
            }),
        )
        .await?;
    }

    Ok(())
}

/// Seeds four example data subject requests covering on-track, due-soon, overdue, and
/// permanently late closed states, and pins two to the example audit engagement so reviewers
/// see selected pseudonymised rows.
async fn seed_dsrs(
    app: &Router,
    state: &AppState,
    operator: &Actor,
    service_scope_id: &str,
    today: NaiveDate,
) -> Result<(), Box<dyn Error>> {
    let on_track_received = today.checked_sub_days(Days::new(5)).unwrap_or(today);
    let due_soon_received = today.checked_sub_days(Days::new(26)).unwrap_or(today);
    let overdue_received = today.checked_sub_days(Days::new(40)).unwrap_or(today);
    let closed_late_received = today.checked_sub_days(Days::new(65)).unwrap_or(today);
    let closed_late_responded = today.checked_sub_days(Days::new(20)).unwrap_or(today);

    let on_track = send(
        app,
        operator,
        "/api/data-subject-requests",
        write(
            operator,
            "example-dsr-on-track",
            json!({
                "requesterRef": "DSR-2026-0101",
                "receivedOn": on_track_received,
                "intakeChannel": "web_form",
                "processingRole": "controller",
                "requesterType": "prospect",
                "requestTypes": ["access"],
                "summary": "A public demo visitor asks for a copy of the server logs held for their IP address.",
                "ownerMemberId": roster::OPERATOR,
                "identityVerificationStatus": "verified",
                "identityVerificationMethod": "Confirmed from the address the request came from",
                "affectedSystemIds": [service_scope_id],
                "requesterDetails": {
                    "fullName": "Alex Morgan",
                    "contactEmail": "alex.morgan@example.invalid",
                    "contactDetails": "Demo visit on compliance.secoa.ai"
                }
            }),
        ),
    )
    .await?;

    send(
        app,
        operator,
        "/api/data-subject-requests",
        write(
            operator,
            "example-dsr-due-soon",
            json!({
                "requesterRef": "DSR-2026-0102",
                "receivedOn": due_soon_received,
                "intakeChannel": "email",
                "processingRole": "controller",
                "requesterType": "other",
                "requestTypes": ["erasure", "restriction"],
                "summary": "A former contributor asks to remove their email from the project's issue tracker and mailing list; signed-off commits stay in the history under the DCO.",
                "ownerMemberId": roster::OPERATOR,
                "identityVerificationStatus": "verified",
                "identityVerificationMethod": "Reply from the email address on their GitHub account",
                "affectedSystemIds": [service_scope_id],
                "requesterDetails": {
                    "fullName": "Samira Patel",
                    "contactEmail": "samira.patel@example.invalid"
                }
            }),
        ),
    )
    .await?;

    send(
        app,
        operator,
        "/api/data-subject-requests",
        write(
            operator,
            "example-dsr-overdue",
            json!({
                "requesterRef": "DSR-2026-0103",
                "receivedOn": overdue_received,
                "intakeChannel": "support_ticket",
                "processingRole": "controller",
                "requesterType": "other",
                "requestTypes": ["rectification"],
                "summary": "A security reporter asks to correct the name credited in a published advisory.",
                "ownerMemberId": roster::OPERATOR,
                "identityVerificationStatus": "requested",
                "identityVerificationMethod": "Confirmed through their GitHub security advisory report",
                "affectedSystemIds": [service_scope_id],
                "requesterDetails": {
                    "fullName": "Jordan Lee",
                    "contactEmail": "jordan.lee@example.invalid"
                }
            }),
        ),
    )
    .await?;

    let closed_late = send(
        app,
        operator,
        "/api/data-subject-requests",
        write(
            operator,
            "example-dsr-closed-late",
            json!({
                "requesterRef": "DSR-2026-0104",
                "receivedOn": closed_late_received,
                "intakeChannel": "email",
                "processingRole": "controller",
                "requesterType": "customer_user",
                "requestTypes": ["portability"],
                "summary": "A sponsor asks for an export of their sponsorship and contact records; it was sent after the one-month deadline.",
                "ownerMemberId": roster::OPERATOR,
                "identityVerificationStatus": "verified",
                "identityVerificationMethod": "Confirmed from the address the request came from",
                "affectedSystemIds": [service_scope_id],
                "requesterDetails": {
                    "fullName": "Taylor Brooks",
                    "contactEmail": "taylor.brooks@example.invalid"
                }
            }),
        ),
    )
    .await?;

    let closed_id = string(&closed_late["request"], "id")?;
    if closed_late["request"]["closedAt"].is_null() {
        send(
            app,
            operator,
            &format!("/api/data-subject-requests/{closed_id}/response"),
            json!({
                "workspaceId": WORKSPACE,
                "memberId": operator.member_id,
                "outcome": "fulfilled",
                "respondedOn": closed_late_responded,
                "responseEvidenceRef": "dsr-delivery-receipt-2026-0104",
                "thirdPartyRightsRedacted": true
            }),
        )
        .await?;
    }

    if let Some(engagement_id) = sqlx::query_scalar::<_, String>(
        "SELECT id FROM audit_engagements WHERE workspace_id = $1 AND revoked_at IS NULL ORDER BY created_at ASC LIMIT 1",
    )
    .bind(WORKSPACE)
    .fetch_optional(&state.pool)
    .await?
    {
        let on_track_id = string(&on_track["request"], "id")?;
        for dsr_id in [on_track_id, closed_id] {
            send(
                app,
                operator,
                &format!("/api/data-subject-requests/{dsr_id}/engagements"),
                json!({
                    "workspaceId": WORKSPACE,
                    "memberId": operator.member_id,
                    "engagementId": engagement_id,
                }),
            )
            .await?;
        }
    }
    Ok(())
}
