use std::path::Path;

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

const PACKS: &str = "/api/framework-packs";
const ISO: &str = "/api/framework-packs/shipped/iso-iec-27001/2022";

fn requirement<'a>(view: &'a Value, identifier: &str) -> &'a Value {
    view["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["identifier"] == identifier)
        .unwrap()
}

fn activation(workspace: &str, request: &str, active: bool) -> Value {
    json!({"workspaceId":workspace,"memberId":"operator","requestId":request,"active":active})
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn framework_packs_activate_map_import_and_refuse_other_roles() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    // A control with a free-text citation recorded before any pack exists.
    let (status, created) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"control",
            "title":"Access reviews","objective":"Review access quarterly.","scope":"Production",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    let citations = format!("/api/controls/{control}/framework-references");
    let (status, _) = call(
        &app,
        &citations,
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","expectedRevision":1,
            "framework":"iso27001","edition":"2022","referenceCode":"a.5.15"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, before) = call(&app, &citations, Some(&operator), None).await;

    // Every new route refuses reviewer, tester, participant and another workspace's operator.
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let routes: Vec<(String, Option<Value>)> = vec![
        (PACKS.into(), None),
        (format!("{ISO}/requirements"), None),
        (
            format!("/api/framework-packs/controls/{control}/requirements"),
            None,
        ),
        (
            format!("{ISO}/activation"),
            Some(activation(&workspace, "denied", true)),
        ),
        (
            format!("{ISO}/mappings"),
            Some(
                json!({"workspaceId":workspace,"memberId":"operator","requestId":"denied",
                "requirementIdentifier":"A.5.15","controlId":control}),
            ),
        ),
        (
            format!("{PACKS}/imports"),
            Some(
                json!({"workspaceId":workspace,"memberId":"operator","requestId":"denied",
                "format":"json","content":"{}"}),
            ),
        ),
        (
            format!("{PACKS}/imports/preview"),
            Some(
                json!({"workspaceId":workspace,"memberId":"operator","requestId":"denied",
                "format":"json","content":"{}"}),
            ),
        ),
    ];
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
    // The foreign operator cannot reach this workspace's control or write into this workspace.
    assert_eq!(
        call(
            &app,
            &format!("/api/framework-packs/controls/{control}/requirements"),
            Some(&foreign),
            None
        )
        .await,
        hidden
    );
    for (path, body) in routes.iter().filter(|(_, body)| body.is_some()) {
        assert_eq!(
            call(&app, path, Some(&foreign), body.clone()).await,
            hidden,
            "{path}"
        );
    }

    // Inactive pack: listed, gap view refused.
    let (status, list) = call(&app, PACKS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["packs"].as_array().unwrap().len(), 3);
    assert!(
        list["packs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|pack| pack["origin"] == "shipped"
                && pack["active"] == false
                && pack["mappedRequirementCount"] == 0)
    );
    assert_eq!(
        call(&app, &format!("{ISO}/requirements"), Some(&operator), None)
            .await
            .0,
        StatusCode::CONFLICT
    );

    // Activation shows every Annex A identifier with No control; replay behaves like other writers.
    let activate = activation(&workspace, "activate-iso", true);
    let (status, activated) = call(
        &app,
        &format!("{ISO}/activation"),
        Some(&operator),
        Some(activate.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activated}");
    assert_eq!(activated["pack"]["active"], true);
    assert_eq!(
        activated["pack"]["activation"]["recordedByMemberId"],
        "operator"
    );
    assert_eq!(
        call(
            &app,
            &format!("{ISO}/activation"),
            Some(&operator),
            Some(activate)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            &format!("{ISO}/activation"),
            Some(&operator),
            Some(activation(&workspace, "activate-iso", false))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let (status, view) = call(&app, &format!("{ISO}/requirements"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK);
    let annex: Vec<&Value> = view["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| {
            item["identifier"]
                .as_str()
                .is_some_and(|id| id.starts_with("A.") && id.matches('.').count() == 2)
        })
        .collect();
    assert_eq!(annex.len(), 93);
    assert!(annex.iter().all(|item| item["state"] == "no_control"));
    assert_eq!(view["counts"], json!({"noControl":100,"mapped":0}));
    // The catalogue counts requirements, not sections, so it agrees with the gap view.
    assert_eq!(view["pack"]["requirementCount"], 100);
    assert!(view.to_string().find('%').is_none());
    assert_eq!(
        view["unmappedCitations"],
        json!([{"controlId":control,"controlTitle":"Access reviews","edition":"2022",
            "referenceCode":"A.5.15","requirementIdentifier":"A.5.15"}])
    );

    // Mapping a control shows it; sections cannot be mapped; replay compares payloads.
    let map = json!({"workspaceId":workspace,"memberId":"operator","requestId":"map-1",
        "requirementIdentifier":"A.5.15","controlId":control});
    let (status, mapped) = call(
        &app,
        &format!("{ISO}/mappings"),
        Some(&operator),
        Some(map.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");
    assert_eq!(mapped["mapping"]["controlRevision"], 1);
    assert_eq!(
        call(&app, &format!("{ISO}/mappings"), Some(&operator), Some(map))
            .await
            .0,
        StatusCode::OK
    );
    let mut reused = json!({"workspaceId":workspace,"memberId":"operator","requestId":"map-1",
        "requirementIdentifier":"A.5.16","controlId":control});
    assert_eq!(
        call(
            &app,
            &format!("{ISO}/mappings"),
            Some(&operator),
            Some(reused.clone())
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    reused["requestId"] = json!("map-section");
    reused["requirementIdentifier"] = json!("A.5");
    assert_eq!(
        call(
            &app,
            &format!("{ISO}/mappings"),
            Some(&operator),
            Some(reused)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (_, view) = call(
        &app,
        &format!("{ISO}/requirements?state=mapped"),
        Some(&operator),
        None,
    )
    .await;
    let mapped_requirement = requirement(&view, "A.5.15");
    assert_eq!(mapped_requirement["state"], "mapped");
    assert_eq!(mapped_requirement["controls"][0]["controlId"], control);
    assert_eq!(
        mapped_requirement["controls"][0]["ownerMemberId"],
        "operator"
    );
    assert_eq!(view["counts"], json!({"noControl":99,"mapped":1}));
    assert_eq!(view["unmappedCitations"], json!([]));
    // The list a Frameworks page shows carries the gap view's `mapped` as the pack's coverage count, and
    // a second control on the same requirement does not count it twice.
    let (status, second) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"control-2",
            "title":"Access removal","objective":"Remove access when people leave.","scope":"Production",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let (status, _) = call(
        &app,
        &format!("{ISO}/mappings"),
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"map-2",
            "requirementIdentifier":"A.5.15","controlId":second["control"]["id"]}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, list) = call(&app, PACKS, Some(&operator), None).await;
    for pack in list["packs"].as_array().unwrap() {
        let expected = if pack["framework"] == "iso-iec-27001" {
            view["counts"]["mapped"].clone()
        } else {
            json!(0)
        };
        assert_eq!(pack["mappedRequirementCount"], expected, "{pack}");
    }
    assert_eq!(
        call(&app, &format!("{ISO}/requirements"), Some(&operator), None)
            .await
            .1["counts"]["mapped"],
        1
    );
    assert!(
        view["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["state"] != "no_control")
    );
    assert_eq!(
        call(
            &app,
            &format!("{ISO}/requirements?section=Z.9"),
            Some(&operator),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Deactivation keeps mappings; reactivation shows them again.
    let (_, deactivated) = call(
        &app,
        &format!("{ISO}/activation"),
        Some(&operator),
        Some(activation(&workspace, "deactivate-iso", false)),
    )
    .await;
    assert_eq!(deactivated["pack"]["active"], false);
    let (_, for_control) = call(
        &app,
        &format!("/api/framework-packs/controls/{control}/requirements"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        for_control["requirements"][0]["requirementIdentifier"],
        "A.5.15"
    );
    assert_eq!(for_control["requirements"][0]["packActive"], false);
    call(
        &app,
        &format!("{ISO}/activation"),
        Some(&operator),
        Some(activation(&workspace, "reactivate-iso", true)),
    )
    .await;
    let (_, view) = call(&app, &format!("{ISO}/requirements"), Some(&operator), None).await;
    assert_eq!(requirement(&view, "A.5.15")["state"], "mapped");

    // A pack with no free-text citation framework (GDPR) lists beside one that has it (ISO).
    let gdpr = "/api/framework-packs/shipped/eu-gdpr/2016-679";
    let (status, _) = call(
        &app,
        &format!("{gdpr}/activation"),
        Some(&operator),
        Some(activation(&workspace, "activate-gdpr", true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        &format!("{gdpr}/mappings"),
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"map-gdpr",
            "requirementIdentifier":"ART-32","controlId":control}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, for_control) = call(
        &app,
        &format!("/api/framework-packs/controls/{control}/requirements"),
        Some(&operator),
        None,
    )
    .await;
    let listed: Vec<(&str, &Value)> = for_control["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["requirementIdentifier"].as_str().unwrap(),
                &item["legacyFramework"],
            )
        })
        .collect();
    assert_eq!(
        listed,
        [("ART-32", &Value::Null), ("A.5.15", &json!("iso27001"))]
    );

    // Free-text citations are unchanged by packs and mappings.
    assert_eq!(
        call(&app, &citations, Some(&operator), None).await.1,
        before
    );

    // A 30-requirement custom CSV imports once; the same file again changes nothing.
    let mut csv = String::from("identifier,title,parent\nOPS,Operations,\n");
    for index in 1..30 {
        csv.push_str(&format!(
            "OPS-{index},Operational requirement {index},OPS\n"
        ));
    }
    let import = |request: &str, content: &str| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request,"format":"csv",
            "content":content,"framework":"internal-ops","name":"Internal operations","edition":"2026",
            "sourceNote":"Written by the operator","licenceNote":"Internal use"})
    };
    let (status, preview) = call(
        &app,
        &format!("{PACKS}/imports/preview"),
        Some(&operator),
        Some(import("import-1", &csv)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["problems"], json!([]));
    assert_eq!(preview["requirements"].as_array().unwrap().len(), 30);
    let (status, imported) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&operator),
        Some(import("import-1", &csv)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["pack"]["origin"], "custom");
    assert_eq!(imported["pack"]["active"], true);
    assert_eq!(imported["pack"]["requirementCount"], 29);
    let (status, again) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&operator),
        Some(import("import-2", &csv)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["pack"]["recorded"], imported["pack"]["recorded"]);
    let custom = "/api/framework-packs/custom/internal-ops/2026";
    let (status, custom_view) = call(
        &app,
        &format!("{custom}/requirements"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(custom_view["pack"]["origin"], "custom");
    assert_eq!(custom_view["counts"], json!({"noControl":29,"mapped":0}));
    assert_eq!(custom_view["pack"]["requirementCount"], 29);
    let (_, list) = call(&app, PACKS, Some(&operator), None).await;
    assert_eq!(
        list["packs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|pack| pack["origin"] == "custom")
            .count(),
        1
    );

    // Different content under the same edition, or a malformed row, imports nothing.
    let changed = csv.replace("Operational requirement 1,", "Changed requirement,");
    assert_eq!(
        call(
            &app,
            &format!("{PACKS}/imports"),
            Some(&operator),
            Some(import("import-3", &changed))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"pack_edition_exists"}))
    );
    let mut broken = import("import-4", "R1,Root\nR2,\"unterminated,R1\nR3,Child,R1\n");
    broken["framework"] = json!("broken");
    let (status, preview) = call(
        &app,
        &format!("{PACKS}/imports/preview"),
        Some(&operator),
        Some(broken.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        preview["problems"],
        json!([{"code":"malformed_row","line":2,"identifier":null}])
    );
    let (status, refused) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&operator),
        Some(broken),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused["problems"][0]["line"], 2);
    assert_eq!(
        call(
            &app,
            "/api/framework-packs/custom/broken/2026/requirements",
            Some(&operator),
            None
        )
        .await,
        hidden
    );

    // Another workspace sees none of this workspace's packs or mappings.
    let (_, foreign_list) = call(&app, PACKS, Some(&foreign), None).await;
    assert!(
        foreign_list["packs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|pack| pack["active"] == false && pack["origin"] == "shipped")
    );
    assert_eq!(
        call(
            &app,
            &format!("{custom}/requirements"),
            Some(&foreign),
            None
        )
        .await,
        hidden
    );
}
