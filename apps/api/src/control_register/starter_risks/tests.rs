use std::path::Path;

use axum::{Router, http::StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const LIBRARY: &str = "/api/starter-risks";
const ADOPTIONS: &str = "/api/starter-risks/adoptions";
const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";
const RISKS: &str = "/api/program/risks";
const PICKED: [&str; 5] = [
    "former-staff-keep-access",
    "excessive-access",
    "stolen-credentials",
    "data-loss-no-backup",
    "phishing",
];

async fn setup() -> (PgPool, Router) {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    (pool, app)
}

fn version() -> i32 {
    match super::shipped() {
        Ok(library) => library.version,
        Err(error) => panic!("{}", error.status()),
    }
}

fn adoption(workspace: &str, request: &str, entries: &[&str]) -> Value {
    json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": request,
        "libraryVersion": version(), "entryIds": entries, "ownerMemberId": "operator"
    })
}

fn entry<'a>(library: &'a Value, id: &str) -> &'a Value {
    library["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == id)
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopting_starter_risks_creates_drafts_linked_to_adopted_controls_once() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "second", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    // Two of the three controls the first risk names are in the register.
    let (status, body) = call(
        &app,
        &format!("{SOC2}/activation"),
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"activate","active":true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(
        &app,
        "/api/starter-controls/adoptions",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "controls",
            "libraryVersion": crate::control_register::starter_controls::library::shipped().map(|library| library.version).unwrap_or_default(),
            "packs": [{"framework":"aicpa-soc2-security","edition":"2017"}],
            "entryIds": ["leavers-and-movers", "access-review"],
            "shownEntryIds": ["leavers-and-movers", "access-review"],
            "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let request = adoption(&workspace, "starter-risks", &PICKED);
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(call(&app, LIBRARY, Some(&reviewer), None).await, wrong_role);
    assert_eq!(
        call(&app, ADOPTIONS, Some(&reviewer), Some(request.clone())).await,
        wrong_role
    );
    assert_eq!(
        call(&app, ADOPTIONS, Some(&foreign), Some(request.clone())).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    let invalid = (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}));
    let malformed: [&[&str]; 3] = [&[], &["phishing", "phishing"], &["no-such-risk"]];
    for entries in malformed {
        assert_eq!(
            call(
                &app,
                ADOPTIONS,
                Some(&operator),
                Some(adoption(&workspace, "malformed", entries))
            )
            .await,
            invalid
        );
    }
    let mut stale = request.clone();
    stale["libraryVersion"] = json!(version() + 1);
    stale["requestId"] = json!("stale");
    assert_eq!(
        call(&app, ADOPTIONS, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"library_changed"}))
    );

    let (status, library) = call(&app, LIBRARY, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{library}");
    let first = entry(&library, PICKED[0]);
    assert_eq!(first["riskId"], Value::Null);
    let linked: Vec<&Value> = first["controls"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|control| !control["controlId"].is_null())
        .collect();
    assert_eq!(linked.len(), 2, "{first}");

    let (status, adopted) = call(&app, ADOPTIONS, Some(&operator), Some(request.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let created = adopted["adoption"]["created"].as_array().unwrap();
    assert_eq!(created.len(), 5);
    assert_eq!(created[0]["entryId"], PICKED[0]);
    assert_eq!(created[0]["linkedControls"], 2);
    // A replay answers the same adoption without creating anything.
    assert_eq!(
        call(&app, ADOPTIONS, Some(&operator), Some(request.clone())).await,
        (StatusCode::OK, adopted.clone())
    );
    let mut different = adoption(&workspace, "starter-risks", &PICKED[..2]);
    different["ownerMemberId"] = json!("operator");
    assert_eq!(
        call(&app, ADOPTIONS, Some(&operator), Some(different)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    assert_eq!(
        call(
            &app,
            ADOPTIONS,
            Some(&operator),
            Some(adoption(&workspace, "again", &PICKED[..1]))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"entry_unavailable"}))
    );

    let (status, drafts) = call(
        &app,
        &format!("{RISKS}?status=draft"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{drafts}");
    let drafts = drafts["risks"].as_array().unwrap();
    assert_eq!(drafts.len(), 5);
    assert!(drafts.iter().all(|risk| risk["draft"] == true));
    let risk_id = created[0]["riskId"].as_str().unwrap();
    let (status, risk) = call(&app, &format!("{RISKS}/{risk_id}"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{risk}");
    let risk = &risk["risk"];
    assert_eq!(risk["likelihood"], "medium");
    assert_eq!(risk["impact"], "high");
    assert_eq!(risk["treatment"]["strategy"], "mitigate");
    assert_eq!(risk["treatmentControlCount"], 2);
    assert!(!risk["annexACodes"].as_array().unwrap().is_empty());

    // Handing a draft to another owner is no reassessment: it stays a draft.
    let second_id = created[1]["riskId"].as_str().unwrap();
    let (status, handed) = call(
        &app,
        &format!("{RISKS}/reassign-owner"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "hand-over",
            "riskIds": [second_id], "ownerMemberId": "second"
        })),
    )
    .await;
    assert!(status.is_success(), "{handed}");
    let (_, second) = call(&app, &format!("{RISKS}/{second_id}"), Some(&operator), None).await;
    assert_eq!(second["risk"]["revision"], 2, "{second}");
    assert_eq!(second["risk"]["draft"], true, "{second}");

    // Reassessing a draft makes it an ordinary risk.
    let (status, revised) = call(
        &app,
        &format!("{RISKS}/{risk_id}/revisions"),
        Some(&operator),
        Some(json!({
            "expectedRevision": 1, "workspaceId": workspace, "memberId": "operator",
            "requestId": "reviewed", "title": risk["title"], "riskStatement": risk["riskStatement"],
            "ownerMemberId": "operator", "likelihood": "low", "impact": "high",
            "treatment": risk["treatment"], "annexACodes": risk["annexACodes"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["risk"]["draft"], false);
    let (_, drafts) = call(
        &app,
        &format!("{RISKS}?status=draft"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(drafts["risks"].as_array().unwrap().len(), 4);

    let (_, library) = call(&app, LIBRARY, Some(&operator), None).await;
    assert_eq!(entry(&library, PICKED[0])["riskId"], json!(risk_id));
    let (_, foreign_library) = call(&app, LIBRARY, Some(&foreign), None).await;
    assert_eq!(entry(&foreign_library, PICKED[0])["riskId"], Value::Null);
}
