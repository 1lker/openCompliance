//! Evidence behind the example's starter controls, so the SOC 2 starter request list shows every
//! kind of readiness: some requests fully evidenced, one whose monthly evidence went stale, one
//! that is not applicable as a whole, one with a single item marked not applicable, one half done
//! (the access review register only) and the rest still missing. Each document is a short synthetic text file uploaded and linked through
//! the product's own routes. Needs private document storage.

use std::{collections::HashMap, error::Error};

use axum::{Router, http::Method};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, request, send, string, upload},
    program::first_day,
    roster,
};
use crate::evidence_store;

const REQUEST_PREFIX: &str = "example-readiness";

/// One synthetic document and the shipped evidence items it answers.
struct Evidence {
    key: &'static str,
    title: &'static str,
    content: &'static str,
    items: &'static [&'static str],
}

const EVIDENCE: [Evidence; 12] = [
    Evidence {
        key: "org-chart",
        title: "Organisation chart and security roles",
        content: "Open Compliance organisation chart (synthetic example)\n\
                  Security owner: maintainer lead. Release owner: core maintainers.\n",
        items: &[
            "leadership-oversight/organisation-chart",
            "roles-and-responsibilities/roles-matrix",
        ],
    },
    Evidence {
        key: "security-policies",
        title: "Information security policy set, approved",
        content: "Information security policy and topic policies (synthetic example)\n\
                  Approved by the maintainers; approval history attached below.\n",
        items: &[
            "security-policy/information-security-policy",
            "security-policy/topic-policies",
            "security-policy/policy-approval-history",
        ],
    },
    Evidence {
        key: "repository-access",
        title: "Repository access list and organisation settings",
        content: "GitHub organisation members, teams and repository roles (synthetic example)\n\
                  Two-factor required for members; reviewed this quarter.\n",
        items: &[
            "source-code-access/repository-access-list",
            "source-code-access/repository-access-review",
            "source-code-access/repository-org-settings",
        ],
    },
    Evidence {
        key: "change-procedure",
        title: "Change management procedure and policy",
        content: "Changes merge by pull request with review and passing checks (synthetic example)\n",
        items: &[
            "change-approval/change-management-procedure",
            "change-management-policy/change-management-policy",
        ],
    },
    Evidence {
        key: "incident-response",
        title: "Incident response plan and tabletop exercise",
        content: "Incident response plan with roles, severities and contacts (synthetic example)\n\
                  Tabletop exercise held and recorded.\n",
        items: &[
            "incident-response/incident-response-plan",
            "incident-response/incident-exercises",
        ],
    },
    Evidence {
        key: "penetration-test",
        title: "Penetration test report",
        content: "External penetration test summary (synthetic example)\nNo high findings open.\n",
        items: &["security-testing/penetration-test-report"],
    },
    Evidence {
        key: "provider-assurance",
        title: "Hosting provider assurance report",
        content: "Cloud provider assurance report covering its data centres (synthetic example)\n",
        items: &["physical-access/provider-physical-assurance"],
    },
    Evidence {
        key: "vulnerability-scans",
        title: "Dependency and image scan results",
        content: "Scan results, remediation tracking and accepted exceptions (synthetic example)\n",
        items: &[
            "vulnerability-management/scan-results",
            "vulnerability-management/remediation-tracking",
            "vulnerability-management/vulnerability-exceptions",
        ],
    },
    Evidence {
        key: "dispatch-oversight",
        title: "Dispatch quarterly operations review",
        content: "Larkfen Dispatch (synthetic) — quarterly review minutes\n\
                  Operations and security leads reviewed 28 shifts and two missed handovers.\n\
                  The steering group approved a deputy for every shift and funded two spare tablets.\n\
                  The duty lead will report missed handovers at the next monthly meeting.\n",
        items: &[
            "leadership-oversight/management-review-records",
            "leadership-oversight/oversight-body-records",
            "leadership-oversight/monitoring-results",
            "leadership-oversight/leadership-commitment",
        ],
    },
    Evidence {
        key: "dispatch-roles",
        title: "Duty appointments and handover review",
        content: "Larkfen Dispatch (synthetic) — appointments approved by operations\n\
                  Neri Vellin, duty lead, records incidents and coordinates device recovery.\n\
                  Tavi Orlen, deputy, checks outstanding alerts and covers missed handovers.\n\
                  Both completed the handover drill. The deputy took over within ten minutes.\n",
        items: &[
            "roles-and-responsibilities/job-descriptions",
            "roles-and-responsibilities/role-appointments",
            "roles-and-responsibilities/accountability-reviews",
        ],
    },
    Evidence {
        key: "dispatch-notices",
        title: "Privacy notice release log",
        content: "Larkfen Dispatch (synthetic) — notice revision 2\n\
                  Signup displays the contact notice before the email field. Invitations now\n\
                  name the inviting dispatcher and show how to decline before joining.\n\
                  Revision 1 covered signup only. Both entry points checked on mobile and desktop.\n",
        items: &[
            "privacy-notices/indirect-collection-notices",
            "privacy-notices/notice-version-history",
            "privacy-notices/collection-point-evidence",
        ],
    },
    Evidence {
        key: "dispatch-processing",
        title: "Dispatch processing inventory and review",
        content: "Larkfen Dispatch (synthetic) — privacy team review\n\
                  Controller: account email for sign-in, erased on closure.\n\
                  Processor: delivery windows on operator instructions, removed after 30 days.\n\
                  Both are routine activities, so the team keeps records for both.\n\
                  The quarterly review matched both entries to the deletion schedule.\n",
        items: &[
            "processing-records/records-of-processing-controller",
            "processing-records/records-of-processing-processor",
            "processing-records/record-exemption-assessment",
            "processing-records/record-review",
        ],
    },
];

/// The documents the example's Trust Center publishes, with who may download each and its public
/// summary. Only these purpose-written files are shared: never select a workspace file by title.
const DISCLOSURES: [(Evidence, &str, &str); 2] = [
    (
        Evidence {
            key: "demo-privacy",
            title: "Privacy notice for the public demo",
            content: "Open Compliance (example document)\n\
                  The public demo shows an example workspace. Most of its records are examples.\n\
                  It also shows public information about this project and its providers. You\n\
                  enter it by choosing a role, without an account. A cookie keeps you in the\n\
                  role you chose. The demo is read-only. It refuses every form you send, also a\n\
                  request for a document, so please do not enter personal data.\n",
            items: &["privacy-notices/privacy-notices"],
        },
        "public",
        "What the public demo asks for, and what it keeps while you look around.",
    ),
    (
        Evidence {
            key: "restore-test",
            title: "Backup and restore test summary",
            content: "Open Compliance (example document)\n\
                  Every week a test upgrades a server with data to the current version, takes a\n\
                  backup and restores it onto a new server. It then checks that the records and\n\
                  documents are there. The steps are public: see the recovery drill in the\n\
                  project's documentation.\n",
            items: &["backups/restore-tests"],
        },
        "on_request",
        "How the project tests that a backup can be restored onto a new server.",
    ),
];
/// The documents earlier versions published, about a service that is not Open Compliance, with
/// the public title of each.
const REPLACED: [(&str, &str); 2] = [
    ("dispatch-contact", "Dispatch contact privacy notice"),
    ("dispatch-recovery", "Service recovery exercise summary"),
];

fn publication_request_id(key: &str) -> String {
    format!("{REQUEST_PREFIX}-publish-{key}")
}

/// Collected monthly; its last results are older than a month, so the request reads stale.
const MONTHLY_ITEM: &str = "vulnerability-management/scan-results";
const STALE_DAYS: u64 = 75;
/// Items marked not applicable, with the request ID suffix of each change and its reason. The
/// emergency-change item is the only item of its request, so that request reads not applicable;
/// the physical access review shares its request with the provider's report, which is linked.
const NOT_APPLICABLE: [(&str, &str, &str); 2] = [
    (
        "physical-access/physical-access-review",
        "physical-access",
        "The project has no offices or hardware of its own; the hosting provider's assurance \
         report covers physical access.",
    ),
    (
        "change-approval/emergency-changes",
        "emergency-changes",
        "There is no separate emergency path: urgent changes merge through the same reviewed pull \
         request as every other change.",
    ),
];

/// The request ID of the link between a document and its `index`th item.
fn link_request_id(evidence: &Evidence, index: usize) -> String {
    format!("{REQUEST_PREFIX}-link-{}-{index}", evidence.key)
}

/// The evidence is complete once its last document's links are written: the marker is the last of
/// them, the final write of the seed. A document has one pin per control, whatever the number of
/// items it is linked to there, so the pins do not hold every link. Links made before migration 0652
/// carry no request themselves; each of those has its own pin, which does.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let last = &EVIDENCE[EVIDENCE.len() - 1];
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM evidence_documents
                        WHERE workspace_id = $1 AND request_id = $2)
             AND EXISTS (SELECT 1 FROM control_evidence_item_documents link
                         JOIN control_document_pins pin
                           ON (pin.workspace_id, pin.id) = (link.workspace_id, link.pin_id)
                         WHERE link.workspace_id = $1 AND link.linked_by_member_id = $3
                           AND COALESCE(link.request_id, pin.request_id) = $4)",
    )
    .bind(WORKSPACE)
    .bind(format!("{REQUEST_PREFIX}-document-{}", last.key))
    .bind(roster::OPERATOR)
    .bind(link_request_id(last, last.items.len() - 1))
    .fetch_one(pool)
    .await
}

/// Every adopted item from the shipped set, by its shipped ID: the control and the item.
pub(super) async fn adopted_items(
    app: &Router,
    operator: &Actor,
) -> Result<HashMap<String, (String, Value)>, Box<dyn Error>> {
    let library = request(app, operator, Method::GET, "/api/starter-controls", None).await?;
    let mut items = HashMap::new();
    for control in library["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry["controlId"].as_str())
    {
        let listed = request(
            app,
            operator,
            Method::GET,
            &format!("/api/controls/{control}/evidence-items"),
            None,
        )
        .await?;
        for item in listed["items"].as_array().into_iter().flatten() {
            if let Some(library_id) = item["libraryItemId"].as_str() {
                items.insert(library_id.to_owned(), (control.to_owned(), item.clone()));
            }
        }
    }
    Ok(items)
}

/// A new revision of the item with `change` applied to its current fields.
async fn revise(
    app: &Router,
    operator: &Actor,
    control: &str,
    item: &Value,
    request_id: &str,
    change: Value,
) -> Result<(), Box<dyn Error>> {
    let mut body = json!({
        "workspaceId": WORKSPACE, "memberId": operator.member_id, "requestId": request_id,
        "expectedRevision": item["revision"], "status": item["status"],
        "notApplicableReason": item["notApplicableReason"],
        "name": item["name"], "description": item["description"], "type": item["type"],
        "cadence": item["cadence"], "interval": item["interval"],
        "providingRole": item["providingRole"], "need": item["need"],
        "requiredWhen": item["requiredWhen"], "rule": item["rule"],
    });
    if let (Some(body), Value::Object(change)) = (body.as_object_mut(), change) {
        body.extend(change);
    }
    send(
        app,
        operator,
        &format!(
            "/api/controls/{control}/evidence-items/{}/revisions",
            string(item, "id")?
        ),
        body,
    )
    .await?;
    Ok(())
}

async fn upload_document(
    app: &Router,
    operator: &Actor,
    evidence: &Evidence,
) -> Result<Value, Box<dyn Error>> {
    let bytes = evidence.content.as_bytes();
    let digest = format!("sha256:{}", evidence_store::sha256(bytes));
    let mut location = url::Url::parse("http://localhost/api/documents")?;
    location
        .query_pairs_mut()
        .append_pair("workspaceId", WORKSPACE)
        .append_pair("memberId", operator.member_id)
        .append_pair(
            "requestId",
            &format!("{REQUEST_PREFIX}-document-{}", evidence.key),
        )
        .append_pair("title", evidence.title)
        .append_pair("classification", "internal")
        .append_pair("ownerMemberId", operator.member_id)
        .append_pair("fileName", &format!("{}.txt", evidence.key))
        .append_pair("sha256", &digest);
    upload(
        app,
        operator,
        &format!(
            "{}?{}",
            location.path(),
            location.query().unwrap_or_default()
        ),
        "text/plain",
        bytes.to_vec(),
    )
    .await
}

/// Uploads a document and links it to the items it answers. Returns the upload's response.
async fn upload_and_link(
    app: &Router,
    operator: &Actor,
    evidence: &Evidence,
    items: &HashMap<String, (String, Value)>,
    evidence_on: NaiveDate,
) -> Result<Value, Box<dyn Error>> {
    let uploaded = upload_document(app, operator, evidence).await?;
    let document = string(&uploaded["document"], "id")?;
    for (index, library_id) in evidence.items.iter().enumerate() {
        let Some((control, item)) = items
            .get(*library_id)
            .filter(|(_, item)| item["status"] == "active")
        else {
            continue;
        };
        send(
            app,
            operator,
            &format!(
                "/api/controls/{control}/evidence-items/{}/documents",
                string(item, "id")?
            ),
            json!({
                "workspaceId": WORKSPACE, "memberId": operator.member_id,
                "requestId": link_request_id(evidence, index),
                "documentId": document,
                "version": uploaded["version"]["version"],
                "evidenceOn": evidence_on,
            }),
        )
        .await?;
    }
    Ok(uploaded)
}

/// The Trust Center's documents are complete once the last of them was published, also when it
/// was withdrawn since.
pub(super) async fn disclosed(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM trust_center_documents
                        WHERE workspace_id = $1 AND published_by_member_id = $2
                          AND request_id = $3)",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .bind(publication_request_id(
        DISCLOSURES[DISCLOSURES.len() - 1].0.key,
    ))
    .fetch_one(pool)
    .await
}

/// Publishes the Trust Center's documents. In an example that already runs, those of an earlier
/// version leave the page first and stay under Evidence. One that someone renamed, or chose as a
/// framework's proof, stays published. A retired control gains nothing.
pub(super) async fn disclose(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
) -> Result<(), Box<dyn Error>> {
    let replaced: Vec<String> = sqlx::query_scalar(
        "SELECT published.id FROM trust_center_documents published
         JOIN unnest($3::text[], $4::text[]) AS replaced (request_id, title)
           ON (replaced.request_id, replaced.title)
              = (published.request_id, published.public_title)
         WHERE published.workspace_id = $1 AND published.published_by_member_id = $2
           AND published.withdrawn_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM trust_center_frameworks framework
                           WHERE (framework.workspace_id, framework.certificate_publication_id)
                                 = (published.workspace_id, published.id))",
    )
    .bind(WORKSPACE)
    .bind(operator.member_id)
    .bind(
        REPLACED
            .map(|(key, _)| publication_request_id(key))
            .to_vec(),
    )
    .bind(REPLACED.map(|(_, title)| title).to_vec())
    .fetch_all(pool)
    .await?;
    for publication in replaced {
        send(
            app,
            operator,
            &format!("/api/trust-center/documents/{publication}/withdraw"),
            json!({"workspaceId": WORKSPACE, "memberId": operator.member_id}),
        )
        .await?;
    }
    let first_day = first_day(pool).await?;
    let mut items = adopted_items(app, operator).await?;
    let retired: Vec<String> = sqlx::query_scalar(
        "SELECT id::text FROM program_controls
         WHERE workspace_id = $1 AND retired_at IS NOT NULL",
    )
    .bind(WORKSPACE)
    .fetch_all(pool)
    .await?;
    items.retain(|_, (control, _)| !retired.contains(control));
    for (evidence, access, summary) in &DISCLOSURES {
        let uploaded = upload_and_link(app, operator, evidence, &items, first_day).await?;
        send(
            app,
            operator,
            "/api/trust-center/documents",
            json!({
                "workspaceId": WORKSPACE, "memberId": operator.member_id,
                "requestId": publication_request_id(evidence.key),
                "documentId": uploaded["document"]["id"],
                "version": uploaded["version"]["version"],
                "publicTitle": evidence.title, "publicSummary": summary,
                "access": access, "confirmNonPublicDisclosure": true,
            }),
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
    let first_day: NaiveDate = first_day(pool).await?;
    let items = adopted_items(app, operator).await?;
    // Work done before the example started is kept: an item the workspace no longer lists, or
    // one it already changed, is left as it is.
    let find = |id: &str| items.get(id).filter(|(_, item)| item["status"] == "active");

    for (library_id, suffix, reason) in NOT_APPLICABLE {
        if let Some((control, item)) = find(library_id) {
            revise(
                app,
                operator,
                control,
                item,
                &format!("{REQUEST_PREFIX}-not-applicable-{suffix}"),
                json!({"status": "not_applicable", "notApplicableReason": reason}),
            )
            .await?;
        }
    }
    if let Some((control, item)) = find(MONTHLY_ITEM).filter(|(_, item)| item["interval"].is_null())
    {
        revise(
            app,
            operator,
            control,
            item,
            &format!("{REQUEST_PREFIX}-monthly"),
            json!({"interval": "monthly"}),
        )
        .await?;
    }

    for evidence in &EVIDENCE {
        let evidence_on = if evidence.items.contains(&MONTHLY_ITEM) {
            first_day
                .checked_sub_days(Days::new(STALE_DAYS))
                .unwrap_or(first_day)
        } else {
            first_day
        };
        upload_and_link(app, operator, evidence, &items, evidence_on).await?;
    }
    // A new workspace's Trust Center starts closed; the example shows an open one.
    let trust_center = request(app, operator, Method::GET, "/api/trust-center", None).await?;
    let settings = &trust_center["settings"];
    if settings["publicVisible"] == false {
        request(
            app,
            operator,
            Method::PUT,
            "/api/trust-center/settings",
            Some(json!({
                "workspaceId": WORKSPACE, "memberId": operator.member_id,
                "expectedUpdatedAt": settings["updatedAt"],
                "publicVisible": true, "subprocessorsEnabled": settings["subprocessorsEnabled"],
            })),
        )
        .await?;
    }
    Ok(())
}
