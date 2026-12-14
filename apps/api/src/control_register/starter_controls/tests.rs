use std::path::Path;

use axum::{Router, http::StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{library, updates};
use crate::{
    AppState,
    access::{self, AccessPolicy, Member, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const LIBRARY: &str = "/api/starter-controls";
const ADOPTIONS: &str = "/api/starter-controls/adoptions";
const IMPORTS: &str = "/api/starter-controls/imports";
const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";
const ISO: &str = "/api/framework-packs/shipped/iso-iec-27001/2022";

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

async fn activate(app: &Router, cookie: &str, workspace: &str, pack: &str) {
    let (status, body) = call(
        app,
        &format!("{pack}/activation"),
        Some(cookie),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("activate-{}", pack.len()),"active":true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

fn adoption(workspace: &str, request: &str, packs: &[(&str, &str)], entries: &[&str]) -> Value {
    json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": request,
        "libraryVersion": shipped().version,
        "packs": packs.iter().map(|(framework, edition)| json!({"framework": framework, "edition": edition})).collect::<Vec<_>>(),
        "entryIds": entries, "ownerMemberId": "operator"
    })
}

/// Library entries that map to at least one of the packs.
fn offered(packs: &[(&str, &str)]) -> Vec<&'static str> {
    shipped()
        .entries
        .iter()
        .filter(|entry| {
            packs
                .iter()
                .any(|(framework, edition)| !entry.codes(framework, edition).is_empty())
        })
        .map(|entry| entry.id.as_str())
        .collect()
}

fn requirement<'a>(view: &'a Value, identifier: &str) -> &'a Value {
    view["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["identifier"] == identifier)
        .unwrap()
}

/// Unwraps a domain result; the failure's status is the panic message.
fn ok<T>(result: Result<T, crate::AppError>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{}", error.status()),
    }
}

fn shipped() -> &'static library::Library {
    ok(library::shipped())
}

async fn count(pool: &PgPool, table: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE workspace_id = $1"
    )))
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn starter_adoption_creates_mapped_controls_once_and_records_not_adopted() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    let deselected = "roles-and-responsibilities";
    let selected: Vec<&str> = offered(&soc2)
        .into_iter()
        .filter(|id| *id != deselected)
        .collect();
    let request = adoption(&workspace, "adopt-soc2", &soc2, &selected);

    // Only operators of this workspace can read the library, adopt, import or update.
    let routes: Vec<(String, Option<Value>)> = vec![
        (LIBRARY.into(), None),
        (ADOPTIONS.into(), Some(request.clone())),
        (
            IMPORTS.into(),
            Some(
                json!({"workspaceId":workspace,"memberId":"operator","requestId":"denied",
                "ownerMemberId":"operator","format":"csv","content":"Backups,Back up data,Production,monthly"}),
            ),
        ),
        (
            "/api/starter-controls/controls/1/library-update".into(),
            None,
        ),
        (
            "/api/starter-controls/controls/1/library-update".into(),
            Some(
                json!({"workspaceId":workspace,"memberId":"operator","requestId":"denied",
                "expectedRevision":1,"libraryVersion":1,"fields":["title"],"requirements":[]}),
            ),
        ),
    ];
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    for (path, body) in &routes {
        assert_eq!(
            call(&app, path, None, body.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
        for cookie in [&reviewer, &tester, &participant] {
            assert_eq!(
                call(&app, path, Some(cookie), body.clone()).await,
                wrong_role,
                "{path}"
            );
        }
    }
    // Another workspace's operator cannot adopt into this workspace.
    assert_eq!(
        call(&app, ADOPTIONS, Some(&foreign), Some(request.clone())).await,
        hidden
    );
    // The owner must be an operator of this workspace.
    for owner in ["reviewer", "nobody"] {
        let mut wrong_owner = request.clone();
        wrong_owner["ownerMemberId"] = json!(owner);
        wrong_owner["requestId"] = json!(format!("owner-{owner}"));
        assert_eq!(
            call(&app, ADOPTIONS, Some(&operator), Some(wrong_owner)).await,
            hidden
        );
    }
    // A pack that is not active cannot be adopted for.
    let (status, body) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(
            &workspace,
            "inactive",
            &[("iso-iec-27001", "2022")],
            &["change-approval"],
        )),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::CONFLICT, json!({"error":"pack_inactive"}))
    );
    assert_eq!(count(&pool, "program_controls", &workspace).await, 0);

    // Acceptance 1: the previewed SOC 2 set is created in one request with mappings and the owner.
    let (status, created) = call(&app, ADOPTIONS, Some(&operator), Some(request.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let adopted = created["adoption"]["created"].as_array().unwrap();
    assert_eq!(adopted.len(), selected.len());
    assert_eq!(created["adoption"]["libraryVersion"], shipped().version);
    assert_eq!(
        count(&pool, "program_controls", &workspace).await,
        selected.len() as i64
    );
    let (_, controls) = call(&app, "/api/controls", Some(&operator), None).await;
    for control in controls["controls"].as_array().unwrap() {
        assert_eq!(control["ownerMemberId"], "operator");
        assert_eq!(control["revision"], 1);
        assert_eq!(control["applicability"], "applicable");
    }
    let change_approval = adopted
        .iter()
        .find(|item| item["entryId"] == "change-approval")
        .unwrap()["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, mapped) = call(
        &app,
        &format!("/api/framework-packs/controls/{change_approval}/requirements"),
        Some(&operator),
        None,
    )
    .await;
    let mut codes: Vec<&str> = mapped["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["requirementIdentifier"].as_str().unwrap())
        .collect();
    codes.sort();
    assert_eq!(codes, ["CC5.2", "CC8.1"]);
    let (_, citations) = call(
        &app,
        &format!("/api/controls/{change_approval}/framework-references"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        citations["references"].as_array().unwrap().len(),
        2,
        "{citations}"
    );

    // Acceptance 2: the same request again creates nothing; a different payload under the same ID is refused.
    let (status, replay) = call(&app, ADOPTIONS, Some(&operator), Some(request.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["adoption"], created["adoption"]);
    assert_eq!(
        count(&pool, "program_controls", &workspace).await,
        selected.len() as i64
    );
    assert_eq!(count(&pool, "control_adoptions", &workspace).await, 1);
    let mut changed = request.clone();
    changed["entryIds"] = json!(["change-approval"]);
    assert_eq!(
        call(&app, ADOPTIONS, Some(&operator), Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    // Adopted entries are not offered again under a new request ID.
    assert_eq!(
        call(
            &app,
            ADOPTIONS,
            Some(&operator),
            Some(adoption(&workspace, "again", &soc2, &["change-approval"]))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"entry_unavailable"}))
    );

    // Acceptance 3: the deselected entry is not created, is listed as not adopted, and the
    // requirement only it covers stays without a control in the gap view.
    assert_eq!(
        created["adoption"]["notAdopted"],
        json!([{"entryId": deselected, "title": "Security roles and responsibilities"}])
    );
    let (_, preview) = call(&app, LIBRARY, Some(&operator), None).await;
    let status_of = |id: &str| {
        preview["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap()["status"]
            .clone()
    };
    assert_eq!(status_of(deselected), "not_adopted");
    assert_eq!(status_of("change-approval"), "adopted");
    assert_eq!(status_of("processing-records"), "available");
    let (status, gaps) = call(&app, &format!("{SOC2}/requirements"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{gaps}");
    assert_eq!(gaps["counts"], json!({"noControl": 1, "mapped": 32}));
    let uncovered = requirement(&gaps, "CC1.5");
    assert_eq!(uncovered["state"], "no_control");
    assert_eq!(uncovered["notAdopted"][0]["entryId"], deselected);
    assert_eq!(requirement(&gaps, "CC1.3")["state"], "mapped");

    // Another workspace sees none of this workspace's adoption.
    let (status, theirs) = call(&app, LIBRARY, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        theirs["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["status"] == "available" && entry["controlId"].is_null())
    );
    assert_eq!(
        call(
            &app,
            &format!("/api/starter-controls/controls/{change_approval}/library-update"),
            Some(&foreign),
            None
        )
        .await,
        hidden
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_adopted_or_imported_control_takes_the_review_interval_it_declares() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    // One entry of each review interval the library declares, so the list stays on one page.
    let mut entries: Vec<&str> = Vec::new();
    let mut seen = Vec::new();
    for id in offered(&soc2) {
        let interval = shipped()
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap()
            .review_interval;
        if !seen.contains(&interval.months()) {
            seen.push(interval.months());
            entries.push(id);
        }
    }
    assert!(entries.len() >= 2, "{entries:?}");
    let (status, created) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "adopt-intervals", &soc2, &entries)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, imported) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"import-intervals",
            "ownerMemberId":"operator","format":"json","content":json!({"formatVersion":1,"controls":[
                {"title":"Imported backup rota","objective":"Back up production data","scope":"Production","reviewInterval":"quarterly"},
                {"title":"Imported access check","objective":"Review access","scope":"All systems","reviewInterval":"Half-yearly"}
            ]}).to_string()})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    // A control made by hand has no interval until an operator sets one.
    let (status, made) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"by-hand",
            "title":"Made by hand","objective":"Written by an operator","scope":"Everything",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2031-01-15"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");

    let (_, listed) = call(&app, "/api/controls", Some(&operator), None).await;
    let controls = listed["controls"].as_array().unwrap();
    assert_eq!(controls.len(), entries.len() + 3);
    let months_of = |title: &str| {
        controls
            .iter()
            .find(|control| control["title"] == title)
            .unwrap_or_else(|| panic!("no control titled {title}"))["reviewIntervalMonths"]
            .clone()
    };
    for id in &entries {
        let entry = shipped()
            .entries
            .iter()
            .find(|entry| entry.id == *id)
            .unwrap();
        assert_eq!(
            months_of(&entry.title),
            json!(entry.review_interval.months()),
            "{id}"
        );
    }
    assert_eq!(months_of("Imported backup rota"), json!(3));
    assert_eq!(months_of("Imported access check"), json!(6));
    assert_eq!(months_of("Made by hand"), Value::Null);
    // The first review is still one interval from today, as before: the control stores that date.
    let adopted = created["adoption"]["created"].as_array().unwrap()[0]["controlId"]
        .as_str()
        .unwrap();
    let (_, page) = call(
        &app,
        &format!("/api/controls/{adopted}/reviews"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        page["schedule"]["dueOn"],
        controls
            .iter()
            .find(|control| control["id"] == adopted)
            .unwrap()["nextReviewOn"]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn starter_adoption_fails_whole_when_one_mapping_cannot_be_recorded() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    // Remove one requirement from this workspace's copy of the pack so the last mapping fails.
    sqlx::query(
        "DELETE FROM framework_pack_requirements WHERE workspace_id = $1 AND identifier = 'CC9.2'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let soc2 = [("aicpa-soc2-security", "2017")];
    let (status, _) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "partial", &soc2, &offered(&soc2))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    for table in [
        "program_controls",
        "control_adoptions",
        "control_adoption_entries",
        "framework_requirement_mappings",
        "control_framework_references",
    ] {
        assert_eq!(count(&pool, table, &workspace).await, 0, "{table}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopting_iso_and_soc2_fills_the_coverage_view_and_the_statement_of_applicability() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    activate(&app, &operator, &workspace, ISO).await;
    let packs = [("aicpa-soc2-security", "2017"), ("iso-iec-27001", "2022")];
    let entries = offered(&packs);
    let (status, created) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "adopt-both", &packs, &entries)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let adopted = created["adoption"]["created"].as_array().unwrap();
    assert_eq!(adopted.len(), entries.len());

    for pack in [SOC2, ISO] {
        let (status, gaps) =
            call(&app, &format!("{pack}/requirements"), Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{gaps}");
        assert_eq!(gaps["counts"]["noControl"], 0, "{pack}");
        assert!(gaps["unmappedCitations"].as_array().unwrap().is_empty());
    }

    let selection: Vec<Value> = adopted
        .iter()
        .map(|control| json!({"controlId": control["controlId"], "controlRevision": 1}))
        .collect();
    let (status, statement) = call(
        &app,
        "/api/program/applicability-statements",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "soa",
            "title": "Statement of Applicability", "entries": selection
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{statement}");
    let id = statement["statement"]["id"].as_str().unwrap();
    let (status, detail) = call(
        &app,
        &format!("/api/program/applicability-statements/{id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let entries = detail["entries"].as_array().unwrap();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|entry| {
        entry["frameworkCitations"]
            .as_array()
            .is_some_and(|citations| !citations.is_empty())
    }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_list_import_reports_rows_and_creates_nothing_on_error() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let import = |request: &str, format: &str, content: &str| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
            "ownerMemberId":"operator","format":format,"content":content})
    };
    let problems = |body: &Value| -> Vec<(String, Option<u64>, Option<String>)> {
        body["problems"]
            .as_array()
            .unwrap()
            .iter()
            .map(|problem| {
                (
                    problem["code"].as_str().unwrap().to_owned(),
                    problem["line"].as_u64(),
                    problem["identifier"].as_str().map(str::to_owned),
                )
            })
            .collect()
    };

    let rows = "title,objective,scope,review_interval,requirements\n\
        Backups,Back up production data,Production,quarterly,CC7.5\n\
        Access review,Review access,All systems,fortnightly,CC6.2\n\
        Change approval,Approve changes,Repositories,monthly,CC8.1;CC99.1\n\
        ,No title,Production,yearly,\n";
    let (status, body) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(import("bad-rows", "csv", rows)),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        problems(&body),
        [
            (
                "invalid_review_interval".to_owned(),
                Some(3),
                Some("fortnightly".to_owned())
            ),
            (
                "unknown_requirement".to_owned(),
                Some(4),
                Some("CC99.1".to_owned())
            ),
            ("empty_title".to_owned(), Some(5), None),
        ]
    );
    let (status, body) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(import(
            "bad-quote",
            "csv",
            "Backups,\"Back up,Production,monthly\n",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        problems(&body),
        [("malformed_row".to_owned(), Some(1), None)]
    );
    let (status, body) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(import(
            "bad-json",
            "json",
            "{\"formatVersion\":1,\n\"controls\":[}",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        problems(&body),
        [("malformed_file".to_owned(), Some(2), None)]
    );
    for table in [
        "program_controls",
        "control_adoptions",
        "framework_requirement_mappings",
    ] {
        assert_eq!(count(&pool, table, &workspace).await, 0, "{table}");
    }

    let good = json!({"formatVersion":1,"controls":[
        {"title":"Backups","objective":"Back up production data","scope":"Production","reviewInterval":"quarterly","requirements":["CC7.5"]},
        {"title":"Access review","objective":"Review access","scope":"All systems","reviewInterval":"Half-yearly"}
    ]})
    .to_string();
    let (status, created) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(import("good", "json", &good)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["adoption"]["created"].as_array().unwrap().len(), 2);
    assert!(created["adoption"]["libraryVersion"].is_null());
    let (status, replay) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(import("good", "json", &good)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["adoption"], created["adoption"]);
    assert_eq!(count(&pool, "program_controls", &workspace).await, 2);
    let (_, gaps) = call(&app, &format!("{SOC2}/requirements"), Some(&operator), None).await;
    assert_eq!(requirement(&gaps, "CC7.5")["state"], "mapped");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_newer_library_never_overwrites_operator_edits() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    let (status, created) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "adopt", &soc2, &["change-approval"])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let id: i64 = control.parse().unwrap();
    let update_path = format!("/api/starter-controls/controls/{control}/library-update");

    // A starter control starts with its library entry's evidence type and test.
    let (_, controls) = call(&app, "/api/controls", Some(&operator), None).await;
    assert_eq!(
        controls["controls"][0]["evidenceCadence"], "continuous_automated",
        "{controls}"
    );
    assert_eq!(
        controls["controls"][0]["automatedRule"],
        "github.change-approval@1"
    );
    // The operator edits the objective and schedules quarterly evidence.
    let mut revision = controls["controls"][0].clone();
    let edited = "Every production change gets a second reviewer from the platform team.";
    revision["objective"] = json!(edited);
    let mut body = json!({"workspaceId":workspace,"memberId":"operator","requestId":"edit","expectedRevision":1});
    for field in [
        "title",
        "objective",
        "scope",
        "ownerMemberId",
        "applicability",
        "nextReviewOn",
    ] {
        body[field] = revision[field].clone();
    }
    body["evidenceCadence"] = json!("periodic_manual");
    body["evidenceInterval"] = json!("quarterly");
    body["evidenceGraceDays"] = json!(10);
    let (status, revised) = call(
        &app,
        &format!("/api/controls/{control}/revisions"),
        Some(&operator),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");

    // With the shipped library there is nothing to apply.
    let (status, same) = call(&app, &update_path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{same}");
    assert_eq!(same["changes"], json!([]));
    assert_eq!(same["entryId"], "change-approval");
    assert_eq!(same["adoptedVersion"], shipped().version);

    // A synthetic next version changes the title and objective and maps one more requirement.
    let mut v2 = shipped().clone();
    v2.version += 1;
    let entry = v2
        .entries
        .iter_mut()
        .find(|entry| entry.id == "change-approval")
        .unwrap();
    entry.title = "Reviewed production changes".into();
    entry.objective = "Each production change is reviewed by a second person.".into();
    entry.mappings[0].requirements.push("CC7.1".into());
    let v2 = library::validate(v2, crate::framework_packs::catalogue::all()).unwrap();
    let member = || {
        Member::new(
            &workspace,
            "operator",
            Role::Operator,
            &open_compliance_core::capabilities::UNCHANGED_INTERNAL_MEMBER,
        )
    };
    let mut tx = pool.begin().await.unwrap();
    let difference =
        serde_json::to_value(ok(updates::difference(&mut tx, member(), id, &v2).await)).unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(difference["currentRevision"], 2);
    let changes = difference["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    let objective = changes
        .iter()
        .find(|change| change["field"] == "objective")
        .unwrap();
    assert_eq!(objective["current"], edited);
    assert_eq!(objective["edited"], true);
    let title = changes
        .iter()
        .find(|change| change["field"] == "title")
        .unwrap();
    assert_eq!(title["edited"], false);
    assert_eq!(
        difference["addedRequirements"],
        json!([{"framework":"aicpa-soc2-security","edition":"2017","identifier":"CC7.1","packActive":true}])
    );
    // Reading the difference changed nothing.
    let (_, controls) = call(&app, "/api/controls", Some(&operator), None).await;
    assert_eq!(controls["controls"][0]["objective"], edited);
    assert_eq!(controls["controls"][0]["revision"], 2);

    // Applying only the title keeps the operator's objective and records revision 3.
    let input = |request: &str, expected: i32| -> updates::ApplyLibraryUpdate {
        serde_json::from_value(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": request,
            "expectedRevision": expected, "libraryVersion": v2.version, "fields": ["title"],
            "requirements": [{"framework":"aicpa-soc2-security","edition":"2017","identifier":"CC7.1"}]
        }))
        .unwrap()
    };
    let mut tx = pool.begin().await.unwrap();
    let stale = updates::apply(&mut tx, member(), id, &v2, input("stale", 1)).await;
    assert_eq!(
        stale.err().map(|error| error.status()),
        Some(StatusCode::CONFLICT)
    );
    tx.rollback().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    let (status, applied) = ok(updates::apply(&mut tx, member(), id, &v2, input("apply", 2)).await);
    tx.commit().await.unwrap();
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(serde_json::to_value(&applied).unwrap()["revision"], 3);
    let mut tx = pool.begin().await.unwrap();
    let (status, _) = ok(updates::apply(&mut tx, member(), id, &v2, input("apply", 2)).await);
    tx.commit().await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let (_, controls) = call(&app, "/api/controls", Some(&operator), None).await;
    assert_eq!(controls["controls"][0]["revision"], 3);
    assert_eq!(
        controls["controls"][0]["title"],
        "Reviewed production changes"
    );
    assert_eq!(controls["controls"][0]["objective"], edited);
    // The library update keeps the operator's evidence schedule.
    assert_eq!(
        controls["controls"][0]["evidenceCadence"],
        "periodic_manual"
    );
    assert_eq!(controls["controls"][0]["evidenceInterval"], "quarterly");
    assert_eq!(controls["controls"][0]["evidenceGraceDays"], 10);
    let (_, mapped) = call(
        &app,
        &format!("/api/framework-packs/controls/{control}/requirements"),
        Some(&operator),
        None,
    )
    .await;
    assert!(
        mapped["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["requirementIdentifier"] == "CC7.1" && item["controlRevision"] == 3)
    );
    let mut tx = pool.begin().await.unwrap();
    let after =
        serde_json::to_value(ok(updates::difference(&mut tx, member(), id, &v2).await)).unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(after["adoptedVersion"], v2.version);
    assert_eq!(after["changes"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn identical_concurrent_imports_create_once_and_replay() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let rows: String = (1..=50)
        .map(|row| format!("Control {row},Objective {row},Production,quarterly\n"))
        .collect();
    let request = json!({"workspaceId":workspace,"memberId":"operator","requestId":"same",
        "ownerMemberId":"operator","format":"csv","content":rows});
    let (first, second) = tokio::join!(
        call(&app, IMPORTS, Some(&operator), Some(request.clone())),
        call(&app, IMPORTS, Some(&operator), Some(request.clone())),
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CREATED],
        "{} {}",
        first.1,
        second.1
    );
    assert_eq!(first.1["adoption"], second.1["adoption"]);
    assert_eq!(count(&pool, "program_controls", &workspace).await, 50);
    assert_eq!(count(&pool, "control_adoptions", &workspace).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn starter_writes_refuse_other_workspaces_wrong_owners_and_oversized_imports() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    let (status, created) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "adopt", &soc2, &["change-approval"])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let import = |member_workspace: &str, request: &str, owner: &str| {
        json!({"workspaceId":member_workspace,"memberId":"operator","requestId":request,
            "ownerMemberId":owner,"format":"csv","content":"Backups,Back up data,Production,monthly"})
    };

    // Another workspace's operator cannot import into or update this workspace's controls, and
    // their own writes cannot reach this workspace's control.
    assert_eq!(
        call(
            &app,
            IMPORTS,
            Some(&foreign),
            Some(import(&workspace, "foreign", "operator"))
        )
        .await,
        hidden
    );
    let update_path = format!("/api/starter-controls/controls/{control}/library-update");
    let update = |member_workspace: &str| {
        json!({"workspaceId":member_workspace,"memberId":"operator","requestId":"foreign",
            "expectedRevision":1,"libraryVersion":shipped().version,"fields":["title"],"requirements":[]})
    };
    assert_eq!(
        call(&app, &update_path, Some(&foreign), Some(update(&workspace))).await,
        hidden
    );
    assert_eq!(
        call(
            &app,
            &update_path,
            Some(&foreign),
            Some(update(&foreign_workspace))
        )
        .await,
        hidden
    );
    // The owner of imported controls must be an operator of this workspace.
    for owner in ["reviewer", "nobody"] {
        assert_eq!(
            call(
                &app,
                IMPORTS,
                Some(&operator),
                Some(import(&workspace, &format!("owner-{owner}"), owner))
            )
            .await,
            hidden
        );
    }
    // An import larger than the server accepts is refused before anything is read.
    let oversized = "x".repeat(3 * 1024 * 1024);
    let (status, _) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(import(&workspace, "oversized", &oversized)),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(count(&pool, "program_controls", &workspace).await, 1);
    assert_eq!(
        count(&pool, "program_controls", &foreign_workspace).await,
        0
    );
    assert_eq!(count(&pool, "control_adoptions", &workspace).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_framework_activated_after_adoption_is_offered_for_new_and_adopted_controls() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    let iso = [("iso-iec-27001", "2022")];
    let (status, created) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "adopt-soc2", &soc2, &offered(&soc2))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (_, before) = call(&app, LIBRARY, Some(&operator), None).await;
    assert_eq!(before["mappingUpdates"], json!([]));

    activate(&app, &operator, &workspace, ISO).await;
    let (status, library) = call(&app, LIBRARY, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{library}");
    // Entries not adopted yet that map to ISO are offered as new controls.
    let available: Vec<&str> = library["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["status"] == "available")
        .map(|entry| entry["id"].as_str().unwrap())
        .filter(|id| offered(&iso).contains(id))
        .collect();
    assert!(!available.is_empty());
    // Controls already adopted get their ISO mappings as a proposed update; nothing changed yet.
    let updates = library["mappingUpdates"].as_array().unwrap().clone();
    assert!(!updates.is_empty());
    assert!(updates.iter().all(|update| {
        update["currentRevision"] == 1
            && update["requirements"]
                .as_array()
                .unwrap()
                .iter()
                .all(|requirement| requirement["framework"] == "iso-iec-27001")
    }));
    let (_, gaps) = call(&app, &format!("{ISO}/requirements"), Some(&operator), None).await;
    assert_ne!(gaps["counts"]["noControl"], 0);

    let apply = |update: &Value, request: &str, requirements: Value| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
            "expectedRevision":update["currentRevision"],"libraryVersion":shipped().version,
            "fields":[],"requirements":requirements})
    };
    let path = |update: &Value| {
        format!(
            "/api/starter-controls/controls/{}/library-update",
            update["controlId"].as_str().unwrap()
        )
    };
    let first = updates
        .iter()
        .find(|update| update["requirements"].as_array().unwrap().len() > 1)
        .unwrap();
    // An empty selection writes nothing; a requirement the update does not offer is refused.
    assert_eq!(
        call(
            &app,
            &path(first),
            Some(&operator),
            Some(apply(first, "empty", json!([])))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let foreign_code =
        json!([{"framework":"iso-iec-27001","edition":"2022","identifier":"A.8.99"}]);
    assert_eq!(
        call(
            &app,
            &path(first),
            Some(&operator),
            Some(apply(first, "unknown", foreign_code))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    for update in &updates {
        let request = format!("map-{}", update["controlId"].as_str().unwrap());
        let (status, applied) = call(
            &app,
            &path(update),
            Some(&operator),
            Some(apply(update, &request, update["requirements"].clone())),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{applied}");
        assert_eq!(applied["revision"], 2);
    }
    // The same request ID replays; with a different choice it is refused, not reported as done.
    let replayed = format!("map-{}", first["controlId"].as_str().unwrap());
    let (status, _) = call(
        &app,
        &path(first),
        Some(&operator),
        Some(apply(first, &replayed, first["requirements"].clone())),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fewer = json!([first["requirements"][0]]);
    assert_eq!(
        call(
            &app,
            &path(first),
            Some(&operator),
            Some(apply(first, &replayed, fewer))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    // Text stays as adopted; the update is a new revision.
    let id: i64 = first["controlId"].as_str().unwrap().parse().unwrap();
    let (revision, title): (i32, String) = sqlx::query_as(
        "SELECT revision, definition->>'title' FROM program_control_revisions
         WHERE workspace_id = $1 AND control_id = $2 ORDER BY revision DESC LIMIT 1",
    )
    .bind(&workspace)
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revision, 2);
    assert_eq!(title, first["title"].as_str().unwrap());

    let (status, created) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "adopt-iso", &iso, &available)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (_, gaps) = call(&app, &format!("{ISO}/requirements"), Some(&operator), None).await;
    assert_eq!(gaps["counts"]["noControl"], 0, "{}", gaps["counts"]);
    let (_, after) = call(&app, LIBRARY, Some(&operator), None).await;
    assert_eq!(after["mappingUpdates"], json!([]));

    // Taking only part of an offer declines the rest; it is not offered again.
    activate(
        &app,
        &operator,
        &workspace,
        "/api/framework-packs/shipped/eu-gdpr/2016-679",
    )
    .await;
    let (_, gdpr) = call(&app, LIBRARY, Some(&operator), None).await;
    let partial = gdpr["mappingUpdates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|update| update["requirements"].as_array().unwrap().len() > 1)
        .unwrap()
        .clone();
    let (status, applied) = call(
        &app,
        &path(&partial),
        Some(&operator),
        Some(apply(
            &partial,
            "partial",
            json!([partial["requirements"][0]]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{applied}");
    let (_, later) = call(&app, LIBRARY, Some(&operator), None).await;
    assert!(
        later["mappingUpdates"]
            .as_array()
            .unwrap()
            .iter()
            .all(|update| update["controlId"] != partial["controlId"])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retired_control_is_never_offered_starter_mappings() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    let (status, created) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "adopt-soc2", &soc2, &offered(&soc2))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    activate(&app, &operator, &workspace, ISO).await;
    let (status, library) = call(&app, LIBRARY, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{library}");
    let updates = library["mappingUpdates"].as_array().unwrap().clone();
    assert!(updates.len() > 1, "{updates:?}");
    let retired = updates[0].clone();
    let retired_id = retired["controlId"].as_str().unwrap();

    let (status, body) = call(
        &app,
        &format!("/api/controls/{retired_id}/retire"),
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"retire-mapped",
            "reason":"Replaced by a newer control."}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, after) = call(&app, LIBRARY, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    let offered_after = after["mappingUpdates"].as_array().unwrap();
    assert_eq!(offered_after.len(), updates.len() - 1, "{after}");
    assert!(
        offered_after
            .iter()
            .all(|update| update["controlId"] != retired["controlId"]),
        "{after}"
    );
    assert_eq!(
        call(
            &app,
            &format!("/api/starter-controls/controls/{retired_id}/library-update"),
            Some(&operator),
            Some(
                json!({"workspaceId":workspace,"memberId":"operator","requestId":"map-retired",
                "expectedRevision":retired["currentRevision"],"libraryVersion":shipped().version,
                "fields":[],"requirements":retired["requirements"]})
            ),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"control_retired"}))
    );
}

/// An adoption request that names the entries the operator was shown.
fn adoption_of_shown(
    workspace: &str,
    request: &str,
    packs: &[(&str, &str)],
    entries: &[&str],
    shown: &[&str],
) -> Value {
    let mut body = adoption(workspace, request, packs, entries);
    body["shownEntryIds"] = json!(shown);
    body
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopting_the_entries_shown_decides_only_those_and_leaves_the_rest_to_the_full_flow() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    let row = "change-approval";
    let deselected = "roles-and-responsibilities";
    let all = offered(&soc2);
    assert!(all.len() > 2);

    // A policy row's flow shows one entry and selects it: one control, nothing recorded as not adopted.
    let request = adoption_of_shown(&workspace, "from-a-row", &soc2, &[row], &[row]);
    let (status, created) = call(&app, ADOPTIONS, Some(&operator), Some(request.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["adoption"]["created"].as_array().unwrap().len(), 1);
    assert_eq!(created["adoption"]["created"][0]["entryId"], row);
    assert_eq!(created["adoption"]["notAdopted"], json!([]));
    assert_eq!(count(&pool, "program_controls", &workspace).await, 1);
    assert_eq!(
        count(&pool, "control_adoption_entries", &workspace).await,
        1
    );

    // The replay returns it; the shown list is part of what the request ID stands for.
    let (status, replay) = call(&app, ADOPTIONS, Some(&operator), Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["adoption"], created["adoption"]);
    let conflict = (StatusCode::CONFLICT, json!({"error":"request_id_reused"}));
    for changed in [
        adoption_of_shown(&workspace, "from-a-row", &soc2, &[row], &[row, deselected]),
        adoption(&workspace, "from-a-row", &soc2, &[row]),
    ] {
        assert_eq!(
            call(&app, ADOPTIONS, Some(&operator), Some(changed)).await,
            conflict
        );
    }
    assert_eq!(count(&pool, "program_controls", &workspace).await, 1);

    // Every other entry is still available: no state in the library, no gap view entry says it was declined.
    let (_, library) = call(&app, LIBRARY, Some(&operator), None).await;
    for entry in library["entries"].as_array().unwrap() {
        let expected = if entry["id"] == row {
            "adopted"
        } else {
            "available"
        };
        assert_eq!(entry["status"], expected, "{entry}");
    }
    let (_, gaps) = call(&app, &format!("{SOC2}/requirements"), Some(&operator), None).await;
    assert!(
        gaps["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["notAdopted"]
                .as_array()
                .is_none_or(|entries| entries.is_empty())),
        "{gaps}"
    );

    // The next full flow, without a shown list, still decides every entry it offers.
    let rest: Vec<&str> = all
        .iter()
        .copied()
        .filter(|id| *id != row && *id != deselected)
        .collect();
    let (status, full) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption(&workspace, "full-flow", &soc2, &rest)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{full}");
    assert_eq!(
        full["adoption"]["created"].as_array().unwrap().len(),
        rest.len()
    );
    assert_eq!(
        full["adoption"]["notAdopted"],
        json!([{"entryId": deselected, "title": "Security roles and responsibilities"}])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_the_shown_entries_that_were_not_selected_are_recorded_as_not_adopted() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    let (selected, declined) = ("change-approval", "roles-and-responsibilities");
    let (status, created) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption_of_shown(
            &workspace,
            "two-shown",
            &soc2,
            &[selected],
            &[declined, selected],
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["adoption"]["created"].as_array().unwrap().len(), 1);
    assert_eq!(
        created["adoption"]["notAdopted"],
        json!([{"entryId": declined, "title": "Security roles and responsibilities"}])
    );
    assert_eq!(
        count(&pool, "control_adoption_entries", &workspace).await,
        2
    );
    let (_, library) = call(&app, LIBRARY, Some(&operator), None).await;
    for entry in library["entries"].as_array().unwrap() {
        let expected = match entry["id"].as_str().unwrap() {
            id if id == selected => "adopted",
            id if id == declined => "not_adopted",
            _ => "available",
        };
        assert_eq!(entry["status"], expected, "{entry}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_shown_list_outside_the_offered_entries_is_refused_and_records_nothing() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2).await;
    let soc2 = [("aicpa-soc2-security", "2017")];
    let row = "change-approval";
    let other = offered(&soc2)
        .into_iter()
        .find(|id| *id != row)
        .expect("a second entry");
    // An entry that exists but is offered for no active pack of the request.
    let unmapped = shipped()
        .entries
        .iter()
        .find(|entry| entry.codes("aicpa-soc2-security", "2017").is_empty())
        .map(|entry| entry.id.as_str())
        .expect("an entry that does not map to SOC 2");
    let invalid = (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}));
    let refused = [
        // An entry no pack offers, one the library lacks, and one repeated.
        adoption_of_shown(&workspace, "unmapped", &soc2, &[row], &[row, unmapped]),
        adoption_of_shown(
            &workspace,
            "unknown",
            &soc2,
            &[row],
            &[row, "no-such-entry"],
        ),
        adoption_of_shown(&workspace, "repeated", &soc2, &[row], &[row, row]),
        // A list that does not hold what is selected, or holds nothing.
        adoption_of_shown(&workspace, "unselected", &soc2, &[row, other], &[row]),
        adoption_of_shown(&workspace, "empty", &soc2, &[row], &[]),
    ];
    for request in refused {
        let id = request["requestId"].clone();
        assert_eq!(
            call(&app, ADOPTIONS, Some(&operator), Some(request)).await,
            invalid,
            "{id}"
        );
    }
    assert_eq!(count(&pool, "control_adoptions", &workspace).await, 0);
    assert_eq!(count(&pool, "program_controls", &workspace).await, 0);

    // An entry adopted in the meantime is no longer offered, so a list that still holds it is refused too.
    let (status, adopted) = call(
        &app,
        ADOPTIONS,
        Some(&operator),
        Some(adoption_of_shown(
            &workspace,
            "first",
            &soc2,
            &[row],
            &[row],
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    assert_eq!(
        call(
            &app,
            ADOPTIONS,
            Some(&operator),
            Some(adoption_of_shown(
                &workspace,
                "stale",
                &soc2,
                &[other],
                &[row, other]
            )),
        )
        .await,
        invalid
    );
    // Selecting the adopted entry again is the conflict it always was.
    assert_eq!(
        call(
            &app,
            ADOPTIONS,
            Some(&operator),
            Some(adoption_of_shown(
                &workspace,
                "again",
                &soc2,
                &[row],
                &[row]
            )),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"entry_unavailable"}))
    );
    assert_eq!(count(&pool, "control_adoptions", &workspace).await, 1);
    assert_eq!(count(&pool, "program_controls", &workspace).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_csv_control_list_splits_codes_on_semicolons_so_a_code_may_hold_a_space() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let pack = json!({
        "formatVersion": 2, "framework": "nist-csf", "name": "NIST Cybersecurity Framework",
        "edition": "2-0", "sourceNote": "NIST CSF 2.0 identifiers.",
        "licenceNote": "Work of the United States Government.",
        "requirements": [
            {"identifier": "GOVERN", "title": "Govern"},
            {"identifier": "GOVERN 1.1", "title": "Legal requirements are understood", "parent": "GOVERN"},
            {"identifier": "GOVERN 1.2", "title": "Leadership is accountable", "parent": "GOVERN"}
        ]
    });
    let (status, imported) = call(
        &app,
        "/api/framework-packs/imports",
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"pack","format":"json",
                "content":pack.to_string()}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let (status, adopted) = call(
        &app,
        IMPORTS,
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"list","ownerMemberId":"operator",
                "format":"csv","content":"Legal duties,Track legal duties,Organization,quarterly, GOVERN 1.1 ;GOVERN 1.2\n"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let (_, view) = call(
        &app,
        "/api/framework-packs/custom/nist-csf/2-0/requirements",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(view["counts"], json!({"noControl":0,"mapped":2}), "{view}");
}
