use std::path::Path;

use axum::{Router, http::StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::library;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, export_csv, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ADOPTIONS: &str = "/api/starter-controls/adoptions";
const IMPORTS: &str = "/api/starter-controls/imports";
const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";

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
async fn identical_concurrent_imports_create_once_and_replay() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let rows: String = (1..=50)
        .map(|row| format!("=Control {row},Objective {row},Production,quarterly\n"))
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

    // The register's download is a control list another workspace can import, with the same names.
    let exported = "/api/controls/export?separator=semicolon";
    let some = export_csv(&app, &format!("{exported}&q=control%2050"), &operator).await;
    assert_eq!(some.lines().count(), 2, "{some}");
    let none = export_csv(&app, &format!("{exported}&health=current"), &operator).await;
    assert_eq!(none.lines().count(), 1, "{none}");
    let all = export_csv(&app, exported, &operator).await;
    assert!(all.contains("\r\n'=Control 50;Objective 50;"), "{all}");
    let elsewhere = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &elsewhere, "operator", Role::Operator).await;
    let none = export_csv(&app, exported, &operator).await;
    assert_eq!(none.lines().count(), 1, "{none}");
    let mut request = request;
    request["workspaceId"] = json!(elsewhere);
    request["content"] = json!(all);
    let (status, copied) = call(&app, IMPORTS, Some(&operator), Some(request)).await;
    assert_eq!(status, StatusCode::CREATED, "{copied}");
    let named: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM program_controls WHERE workspace_id=$1 AND title LIKE '=Control %'",
    )
    .bind(&elsewhere)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(named, 50);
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
