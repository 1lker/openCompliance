use std::path::Path;

use axum::{extract::DefaultBodyLimit, http::StatusCode};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

mod editor;
mod official_headings_data;
mod official_headings_migration;
mod readiness;

const PACKS: &str = "/api/framework-packs";
const ISO: &str = "/api/framework-packs/shipped/iso-iec-27001/2022";

#[test]
fn publisher_import_matches_the_published_api_contract() {
    let schema = serde_json::to_value(crate::openapi::contract().unwrap()).unwrap();
    let web = Path::new(env!("CARGO_MANIFEST_DIR")).join("../web");
    let snapshot: Value =
        serde_json::from_slice(&std::fs::read(web.join("openapi.json")).unwrap()).unwrap();
    // Other domains expose extra fields with test-support enabled.
    for name in ["Publisher", "ImportSource"] {
        let generated = &schema["components"]["schemas"][name];
        assert!(generated.is_object(), "{name}");
        assert_eq!(
            generated, &snapshot["components"]["schemas"][name],
            "{name}"
        );
    }
    let publishers = schema["components"]["schemas"]["Publisher"]["enum"]
        .as_array()
        .unwrap();
    let union = publishers
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join(" | ");
    let types = std::fs::read_to_string(web.join("src/generated/schema.d.ts")).unwrap();
    assert!(types.contains(&format!("Publisher: {union};")));
}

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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    assert_eq!(list["packs"].as_array().unwrap().len(), 33);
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

/// A pack shaped like NIST SP 800-53: a family that only groups controls, a base control that is
/// itself a requirement over its enhancement, and two families the pack marks as sections, one
/// with nothing under it.
fn marked_pack() -> Value {
    json!({
        "formatVersion": 2, "framework": "nist-sp-800-53", "name": "NIST SP 800-53",
        "edition": "r5", "sourceEdition": "Revision 5, Release 5.2.0",
        "sourceNote": "NIST SP 800-53 Rev. 5 control identifiers.",
        "licenceNote": "Work of the United States Government.",
        "requirements": [
            {"identifier": "AC", "title": "Access control", "kind": "family"},
            {"identifier": "AC-2", "title": "Account management", "parent": "AC", "section": false,
             "kind": "base_control", "baselines": ["low", "moderate", "high"]},
            {"identifier": "AC-2(1)", "title": "Automated account management", "parent": "AC-2",
             "kind": "control_enhancement", "baselines": ["moderate", "high"]},
            {"identifier": "AT", "title": "Awareness and training", "section": true},
            {"identifier": "AT-2", "title": "Literacy training", "parent": "AT", "appliesFrom": "2027-01-01"},
            {"identifier": "AU", "title": "Audit and accountability", "section": true}
        ]
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_parent_marked_as_a_requirement_maps_counts_and_imports_and_a_section_refuses() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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
    let import = |request: &str, file: &Value| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request,"format":"json",
            "content":file.to_string()})
    };

    // The pack imports with its source's edition, identifiers and details.
    let (status, preview) = call(
        &app,
        &format!("{PACKS}/imports/preview"),
        Some(&operator),
        Some(import("preview-marked", &marked_pack())),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["problems"], json!([]));
    let (status, imported) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&operator),
        Some(import("import-marked", &marked_pack())),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    // AC-2, AC-2(1) and AT-2 are requirements; AC, AT and AU are sections.
    assert_eq!(imported["pack"]["requirementCount"], 3);
    assert_eq!(
        imported["pack"]["sourceEdition"],
        "Revision 5, Release 5.2.0"
    );

    // A control maps to the base control and to its enhancement; a section refuses as before.
    let pack = "/api/framework-packs/custom/nist-sp-800-53/r5";
    let (status, created) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"control",
            "title":"Account management","objective":"Manage accounts.","scope":"Production",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    let map = |request: &str, requirement: &str| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
            "requirementIdentifier":requirement,"controlId":control})
    };
    for (request, requirement) in [("map-ac-2", "AC-2"), ("map-ac-2-1", "AC-2(1)")] {
        let (status, mapped) = call(
            &app,
            &format!("{pack}/mappings"),
            Some(&operator),
            Some(map(request, requirement)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{requirement}: {mapped}");
    }
    for (request, requirement) in [("map-ac", "AC"), ("map-at", "AT"), ("map-au", "AU")] {
        assert_eq!(
            call(
                &app,
                &format!("{pack}/mappings"),
                Some(&operator),
                Some(map(request, requirement))
            )
            .await,
            (
                StatusCode::CONFLICT,
                json!({"error":"requirement_is_section"})
            ),
            "{requirement}"
        );
    }

    // Both count in the gap view and the pack list; the details come back as the pack gave them.
    let (status, view) = call(&app, &format!("{pack}/requirements"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["counts"], json!({"noControl":1,"mapped":2}));
    assert_eq!(view["pack"]["requirementCount"], 3);
    assert_eq!(view["pack"]["mappedRequirementCount"], 2);
    let states: Vec<(&str, &str)> = view["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["identifier"].as_str().unwrap(),
                item["state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        states,
        [
            ("AC", "section"),
            ("AC-2", "mapped"),
            ("AC-2(1)", "mapped"),
            ("AT", "section"),
            ("AT-2", "no_control"),
            ("AU", "section")
        ]
    );
    assert_eq!(
        requirement(&view, "AC-2")["details"],
        json!({"kind":"base_control","baselines":["low","moderate","high"]})
    );
    assert_eq!(
        requirement(&view, "AT-2")["details"],
        json!({"appliesFrom":"2027-01-01"})
    );
    assert!(requirement(&view, "AT")["details"].is_null());
    let (_, list) = call(&app, PACKS, Some(&operator), None).await;
    let listed = list["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["origin"] == "custom" && item["framework"] == "nist-sp-800-53")
        .unwrap();
    assert_eq!(
        (
            &listed["requirementCount"],
            &listed["mappedRequirementCount"]
        ),
        (&json!(3), &json!(2))
    );

    // Importing a control list maps to the marked parent and refuses the section.
    let control_list = |request: &str, requirement: &str| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
            "ownerMemberId":"operator","format":"json","content":json!({"formatVersion":1,"controls":[
                {"title":format!("Imported {requirement}"),"objective":"Manage accounts","scope":"Production",
                 "reviewInterval":"quarterly","requirements":[requirement]}
            ]}).to_string()})
    };
    let (status, adopted) = call(
        &app,
        "/api/starter-controls/imports",
        Some(&operator),
        Some(control_list("list-ac-2", "AC-2")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    for section in ["AC", "AU"] {
        let (status, refused) = call(
            &app,
            "/api/starter-controls/imports",
            Some(&operator),
            Some(control_list(
                &format!("list-{}", section.to_lowercase()),
                section,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(
            refused["problems"],
            json!([{"code":"unknown_requirement","line":1,"identifier":section}])
        );
    }
    let (_, view) = call(&app, &format!("{pack}/requirements"), Some(&operator), None).await;
    assert_eq!(
        requirement(&view, "AC-2")["controls"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_import_names_the_requirement_field_and_rule_it_refuses() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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
    let mut unknown = marked_pack();
    unknown["baselineSummary"] = json!({"low": 149});
    unknown["requirements"][1]["note"] = json!("Not a field of the format");
    let mut older = marked_pack();
    older["formatVersion"] = json!(1);
    older.as_object_mut().unwrap().remove("sourceEdition");
    older["requirements"] = json!([
        {"identifier":"AT-2","title":"Literacy training","appliesFrom":"2027-01-01"}
    ]);
    let mut long_title = marked_pack();
    long_title["requirements"][2]["title"] = json!("x".repeat(161));
    let mut bad_value = marked_pack();
    bad_value["requirements"][4]["appliesFrom"] = json!("1 January 2027");
    let mut no_version = marked_pack();
    no_version.as_object_mut().unwrap().remove("formatVersion");
    let repeated = marked_pack().to_string().replacen(
        r#""title":"Account management""#,
        r#""title":"Account management","title":"Accounts""#,
        1,
    );
    assert_ne!(repeated, marked_pack().to_string());
    let cases = [
        (
            unknown.to_string(),
            json!([
                {"code":"unknown_field","line":null,"identifier":null,"field":"baselineSummary"},
                {"code":"unknown_field","line":2,"identifier":"AC-2","field":"note"}
            ]),
        ),
        (
            older.to_string(),
            json!([{"code":"field_not_in_format_version","line":1,"identifier":"AT-2","field":"appliesFrom"}]),
        ),
        (
            long_title.to_string(),
            json!([{"code":"invalid_title","line":3,"identifier":"AC-2(1)","field":"title"}]),
        ),
        (
            bad_value.to_string(),
            json!([{"code":"invalid_field","line":5,"identifier":"AT-2","field":"appliesFrom"}]),
        ),
        (
            no_version.to_string(),
            json!([{"code":"missing_field","line":null,"identifier":null,"field":"formatVersion"}]),
        ),
        (
            repeated,
            json!([{"code":"duplicate_field","line":2,"identifier":"AC-2","field":"title"}]),
        ),
    ];
    for (index, (file, problems)) in cases.into_iter().enumerate() {
        let body = json!({"workspaceId":workspace,"memberId":"operator",
            "requestId":format!("refused-{index}"),"format":"json","content":file});
        let (status, preview) = call(
            &app,
            &format!("{PACKS}/imports/preview"),
            Some(&operator),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(preview["problems"], problems, "{file}");
        assert_eq!(
            call(
                &app,
                &format!("{PACKS}/imports"),
                Some(&operator),
                Some(body)
            )
            .await,
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error":"invalid_pack","problems":problems})
            )
        );
    }
    // A refused import stores nothing: the workspace lists no custom pack.
    let (status, list) = call(&app, PACKS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert!(
        list["packs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|pack| pack["origin"] == "shipped"),
        "{list}"
    );
}

/// The Turkish and Australian packs activate in a workspace with every requirement at `No
/// control`, their source edition and the levels their source gives each requirement.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_turkish_and_australian_packs_activate_with_their_edition_and_levels() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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
    // Framework, edition, the edition as the source names it, mappable requirements, and one
    // requirement with what its source says about it.
    let packs = [
        (
            "tr-kvkk",
            "6698-2024",
            "Law No. 6698 of 24 March 2016, as amended by Law No. 7499 (applying from 1 June 2024), with the implementing regulations, communiqués and binding Personal Data Protection Board decisions in force in December 2026",
            61,
            "MADDE-12-5",
            None,
        ),
        (
            "tr-big-rehberi",
            "1.1-2026-03",
            "Version 1.1, 1 March 2026",
            661,
            "4.5.1.1",
            Some(json!({"criticalityLevel":"1,2,3"})),
        ),
        (
            "au-essential-eight",
            "2023-11-ism-2026.09.4",
            "November 2023 Maturity Model / September 2026 ISM OSCAL Baselines (v2026.09.4)",
            126,
            "ISM-1173",
            Some(json!({"maturityLevels":["ML2","ML3"]})),
        ),
    ];
    for (framework, edition, source_edition, requirements, identifier, details) in packs {
        let path = format!("{PACKS}/shipped/{framework}/{edition}");
        let (status, activated) = call(
            &app,
            &format!("{path}/activation"),
            Some(&operator),
            Some(activation(
                &workspace,
                &format!("activate-{framework}"),
                true,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{activated}");
        let (status, view) =
            call(&app, &format!("{path}/requirements"), Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(
            view["counts"],
            json!({"noControl":requirements,"mapped":0}),
            "{framework}"
        );
        assert_eq!(view["pack"]["requirementCount"], requirements);
        assert_eq!(view["pack"]["sourceEdition"], source_edition, "{framework}");
        assert!(
            view["pack"]["licenceNote"]
                .as_str()
                .is_some_and(|note| !note.is_empty())
        );
        assert_eq!(
            requirement(&view, identifier).get("details"),
            details.as_ref(),
            "{framework} {identifier}"
        );
    }
}

#[derive(Clone, Copy)]
struct ShippedNoteCopy {
    framework: &'static str,
    edition: &'static str,
    name: &'static str,
    legacy_framework: Option<&'static str>,
    old_source_note: &'static str,
    old_licence_note: &'static str,
    old_digest: &'static str,
    new_digest: &'static str,
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn framework_pack_notes_migration_updates_unchanged_shipped_copies_only() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&url, "oc_pack_notes_migration", |pool| async move {
        let full = &open_compliance_migrations::MIGRATOR;
        let is_notes_migration = |migration: &sqlx::migrate::Migration| {
            migration.description.replace('_', " ") == "framework pack notes"
        };
        let notes_sql = full
            .migrations
            .iter()
            .find(|migration| is_notes_migration(migration))
            .map(|migration| migration.sql.clone());
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
        // Stop just before this migration, so it and every later pack refresh run in order.
        let notes_version = full
            .migrations
            .iter()
            .find(|migration| is_notes_migration(migration))
            .map(|migration| migration.version)
            .expect("notes migration must exist");
        earlier.migrations = std::borrow::Cow::Owned(
            full.migrations
                .iter()
                .filter(|migration| migration.version < notes_version)
                .cloned()
                .collect(),
        );
        earlier.run(&pool).await.unwrap();

        let packs = [
            ShippedNoteCopy {
                framework: "aicpa-soc2-security",
                edition: "2017",
                name: "SOC 2 Security (Common Criteria)",
                legacy_framework: Some("soc2"),
                old_source_note: "Identifiers follow the Common Criteria CC1.1 to CC9.2 of the AICPA 2017 Trust Services Criteria. Titles are short paraphrases written for this project and are not the official text. Consult the official source for the requirement wording.",
                old_licence_note: "The Trust Services Criteria are copyrighted by the AICPA. This pack contains identifiers and project-written titles only.",
                old_digest: "bb6dcae493a0b76e7e3c79037ac38bafd32455458607b944632f334b7447f68c",
                new_digest: "e8c860bee295bb0f21f5096f85af21f3194f47782e2c7a6508b37c48b1c771fe",
            },
            ShippedNoteCopy {
                framework: "iso-iec-27001",
                edition: "2022",
                name: "ISO/IEC 27001",
                legacy_framework: Some("iso27001"),
                old_source_note: "Identifiers follow ISO/IEC 27001:2022 (management system clauses 4 to 10 and Annex A). Titles are short paraphrases written for this project and are not the official text. Consult the official source for the requirement wording.",
                old_licence_note: "The standard is copyrighted by ISO and IEC. This pack contains identifiers and project-written titles only.",
                old_digest: "679b9b2cb6a58a03fa9cf6f10f67f8a18d598bcfe6c46849b1b2c827a2d21fc9",
                new_digest: "aadb7c2d7925c218c6d3171285cfbbfd901923cbb10c529e65ca88e2c62fb83d",
            },
            ShippedNoteCopy {
                framework: "eu-gdpr",
                edition: "2016-679",
                name: "GDPR",
                legacy_framework: None,
                old_source_note: "Identifiers are article numbers of Regulation (EU) 2016/679, grouped into project-defined sections. Titles are short paraphrases written for this project and are not the official text. Consult the official source for the requirement wording.",
                old_licence_note: "The regulation text is published by the European Union. This pack contains article numbers and project-written titles only.",
                old_digest: "e04530b4ae08f408080b22e6bd95c36ab3326f704b4ccd288ac058cb533dd819",
                new_digest: "357b29264909adb9391f0ce3773bb2a75d17f6863cc4ddf408499100b3319795",
            },
        ];

        for workspace in ["legacy", "edited", "fresh"] {
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(workspace)
                .execute(&pool)
                .await
                .unwrap();
        }
        let insert = "INSERT INTO framework_packs
            (workspace_id, origin, framework, edition, name, source_note, licence_note,
             legacy_framework, content_digest, recorded_by_member_id, request_id)
            VALUES ($1, $2::framework_pack_origin, $3, $4, $5, $6, $7, $8::control_framework,
                    $9, 'operator', $10)";

        // Pre-migration shipped copies for all three packs, plus a custom pack carrying the exact
        // same framework, edition, notes and digest as the old ISO/IEC 27001 copy.
        for pack in packs {
            sqlx::query(insert)
                .bind("legacy")
                .bind("shipped")
                .bind(pack.framework)
                .bind(pack.edition)
                .bind(pack.name)
                .bind(pack.old_source_note)
                .bind(pack.old_licence_note)
                .bind(pack.legacy_framework)
                .bind(pack.old_digest)
                .bind(format!("shipped-{}", pack.framework))
                .execute(&pool)
                .await
                .unwrap();
        }
        let iso = packs[1];
        sqlx::query(insert)
            .bind("legacy")
            .bind("custom")
            .bind(iso.framework)
            .bind(iso.edition)
            .bind(iso.name)
            .bind(iso.old_source_note)
            .bind(iso.old_licence_note)
            .bind(None::<&str>)
            .bind(iso.old_digest)
            .bind("custom-iso")
            .execute(&pool)
            .await
            .unwrap();

        // Shipped copies whose source_note, licence_note or content_digest differs from main's
        // shipped values must stay untouched.
        let edited_cases = [
            (
                packs[0],
                "Custom SOC 2 source note.",
                packs[0].old_licence_note,
                packs[0].old_digest,
                "edited-source",
            ),
            (
                packs[1],
                packs[1].old_source_note,
                "Custom ISO licence note.",
                packs[1].old_digest,
                "edited-licence",
            ),
            (
                packs[2],
                packs[2].old_source_note,
                packs[2].old_licence_note,
                "0000000000000000000000000000000000000000000000000000000000000000",
                "edited-digest",
            ),
        ];
        for (pack, source_note, licence_note, digest, request_id) in edited_cases {
            sqlx::query(insert)
                .bind("edited")
                .bind("shipped")
                .bind(pack.framework)
                .bind(pack.edition)
                .bind(pack.name)
                .bind(source_note)
                .bind(licence_note)
                .bind(pack.legacy_framework)
                .bind(digest)
                .bind(request_id)
                .execute(&pool)
                .await
                .unwrap();
        }

        full.run(&pool).await.unwrap();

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
        let fresh_op = sign_in(&pool, &app, "fresh", "operator", Role::Operator).await;
        let legacy_op = sign_in(&pool, &app, "legacy", "operator", Role::Operator).await;
        let (_, fresh_list) = call(&app, PACKS, Some(&fresh_op), None).await;
        let fresh_notes = |framework: &str| {
            let item = fresh_list["packs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|pack| pack["origin"] == "shipped" && pack["framework"] == framework)
                .unwrap();
            (
                item["sourceNote"].as_str().unwrap().to_owned(),
                item["licenceNote"].as_str().unwrap().to_owned(),
            )
        };

        let read_row = |workspace: &'static str, origin: &'static str, framework: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_as::<_, (String, String, String)>(
                    "SELECT source_note, licence_note, content_digest
                     FROM framework_packs
                     WHERE workspace_id = $1 AND origin = $2::framework_pack_origin
                       AND framework = $3",
                )
                .bind(workspace)
                .bind(origin)
                .bind(framework)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };

        for run in 0..2 {
            if run > 0 {
                let sql = notes_sql
                    .clone()
                    .expect("framework_pack_notes migration must exist");
                let rerun = sqlx::raw_sql(sql).execute(&pool).await.unwrap();
                assert_eq!(
                    rerun.rows_affected(),
                    0,
                    "second migration run changed rows"
                );
            }

            let (_, legacy_list) = call(&app, PACKS, Some(&legacy_op), None).await;
            for pack in packs {
                let (expected_source, expected_licence) = fresh_notes(pack.framework);
                let row = read_row("legacy", "shipped", pack.framework).await;
                assert_eq!(
                    row,
                    (
                        expected_source.clone(),
                        expected_licence.clone(),
                        pack.new_digest.to_owned(),
                    ),
                    "run {run}: shipped {}",
                    pack.framework
                );
                let listed = legacy_list["packs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|item| item["origin"] == "shipped" && item["framework"] == pack.framework)
                    .unwrap();
                assert_eq!(
                    listed["sourceNote"], expected_source,
                    "run {run}: {}",
                    pack.framework
                );
                assert_eq!(
                    listed["licenceNote"], expected_licence,
                    "run {run}: {}",
                    pack.framework
                );
            }

            assert_eq!(
                read_row("legacy", "custom", iso.framework).await,
                (
                    iso.old_source_note.to_owned(),
                    iso.old_licence_note.to_owned(),
                    iso.old_digest.to_owned(),
                ),
                "run {run}: custom pack changed"
            );

            for (pack, source_note, licence_note, digest, label) in edited_cases {
                assert_eq!(
                    read_row("edited", "shipped", pack.framework).await,
                    (
                        source_note.to_owned(),
                        licence_note.to_owned(),
                        digest.to_owned(),
                    ),
                    "run {run}: {label}"
                );
            }
        }
    })
    .await;
}

const NIS2: &str = "/api/framework-packs/shipped/eu-nis2/2022-2555-2024-2690";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_shipped_pack_activates_and_lists_the_requirements_it_ships() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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

    let (status, list) = call(&app, PACKS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let packs = list["packs"].as_array().unwrap();
    let mut frameworks: Vec<&str> = packs
        .iter()
        .map(|pack| pack["framework"].as_str().unwrap())
        .collect();
    frameworks.sort_unstable();
    assert_eq!(
        frameworks,
        [
            "21-cfr-part-11",
            "aicpa-soc2-availability",
            "aicpa-soc2-confidentiality",
            "aicpa-soc2-privacy",
            "aicpa-soc2-processing-integrity",
            "aicpa-soc2-security",
            "au-essential-eight",
            "ca-pipeda",
            "ccpa-cpra",
            "cmmc",
            "eu-ai-act",
            "eu-cra",
            "eu-dora",
            "eu-gdpr",
            "eu-nis2",
            "fedramp",
            "ferpa",
            "fr-hds",
            "ftc-safeguards",
            "hipaa-security-rule",
            "iso-iec-27001",
            "iso-iec-27701",
            "iso-iec-42001",
            "nist-ai-rmf",
            "nist-csf",
            "nist-sp-800-171",
            "nist-sp-800-53",
            "nydfs-500",
            "pci-dss",
            "tr-big-rehberi",
            "tr-kvkk",
            "uk-cyber-essentials",
            "uk-gdpr"
        ]
    );
    // Last pack first, so a pack that lists a policy under its own name would name the shared row.
    for pack in packs.iter().rev() {
        let framework = pack["framework"].as_str().unwrap();
        let path = format!(
            "{PACKS}/shipped/{framework}/{}",
            pack["edition"].as_str().unwrap()
        );
        // Only the pack whose source does not number its requirements says its codes are ours.
        assert_eq!(
            pack["assignedIdentifiers"] == true,
            framework == "uk-cyber-essentials",
            "{framework}"
        );
        assert!(
            pack["sourceNote"]
                .as_str()
                .is_some_and(|note| !note.is_empty())
                && pack["licenceNote"]
                    .as_str()
                    .is_some_and(|note| !note.is_empty()),
            "{framework}"
        );
        let (status, activated) = call(
            &app,
            &format!("{path}/activation"),
            Some(&operator),
            Some(activation(
                &workspace,
                &format!("activate-{framework}"),
                true,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{framework}: {activated}");
        let (status, view) =
            call(&app, &format!("{path}/requirements"), Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{framework}: {view}");
        // The label the register and the gap view read comes from the stored pack as well.
        assert_eq!(
            activated["pack"]["assignedIdentifiers"] == true,
            framework == "uk-cyber-essentials",
            "{framework}: activation"
        );
        assert_eq!(
            view["pack"]["assignedIdentifiers"] == true,
            framework == "uk-cyber-essentials",
            "{framework}: requirement view"
        );
        let listed = view["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["state"] != "section")
            .count();
        assert!(listed > 0, "{framework}");
        assert_eq!(
            view["counts"],
            json!({"noControl": listed, "mapped": 0}),
            "{framework}"
        );
        assert_eq!(view["pack"]["requirementCount"], listed, "{framework}");
        // Activation stores every requirement the shipped pack has, parents marked as requirements included.
        assert_eq!(pack["requirementCount"], listed, "{framework}");
    }

    // Every policy the active packs list reads by one title, whichever pack was activated first.
    let (status, required) = call(
        &app,
        "/api/program/policies/required",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{required}");
    let mut titles: Vec<&str> = required["notAdopted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|policy| policy["title"].as_str().unwrap())
        .collect();
    titles.sort_unstable();
    assert_eq!(
        titles,
        [
            "Acceptable use policy",
            "Access control policy",
            "Backup policy",
            "Business continuity policy",
            "Change management policy",
            "Cryptography and key management policy",
            "Data protection policy",
            "Incident response policy",
            "Information classification and handling policy",
            "Information security policy",
            "Logging and monitoring policy",
            "Personal data breach response plan",
            "Personal data storage and disposal policy",
            "Physical and environmental security policy",
            "Remote working policy",
            "Risk management policy",
            "Special categories of personal data security policy",
            "Supplier security policy"
        ]
    );

    // The pack gives each requirement's dates and scope, and the view returns them as given.
    let (_, view) = call(&app, &format!("{NIS2}/requirements"), Some(&operator), None).await;
    assert_eq!(
        requirement(&view, "ART-21(2)(e)")["details"],
        json!({"appliesFrom":"2024-10-18","entityScope":"essential_and_important"})
    );

    // A parent the pack marks as a requirement takes a control; the section above it does not.
    let (status, created) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"control",
            "title":"Security policy","objective":"Keep a security policy.","scope":"Production",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    let map = |request: &str, requirement: &str| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
            "requirementIdentifier":requirement,"controlId":control})
    };
    for (request, requirement) in [("map-art-23", "ART-23"), ("map-cir-1-1", "CIR-1.1")] {
        let (status, mapped) = call(
            &app,
            &format!("{NIS2}/mappings"),
            Some(&operator),
            Some(map(request, requirement)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{requirement}: {mapped}");
    }
    assert_eq!(
        call(
            &app,
            &format!("{NIS2}/mappings"),
            Some(&operator),
            Some(map("map-cir-1", "CIR-1"))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"requirement_is_section"})
        )
    );

    // US packs carry baselines, levels, risk classes, and parent requirements marked mappable.
    let sp80053 = "/api/framework-packs/shipped/nist-sp-800-53/r5-5.2.0";
    let (_, sp_view) = call(
        &app,
        &format!("{sp80053}/requirements"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(sp_view["counts"], json!({"noControl": 1014, "mapped": 0}));
    assert_eq!(
        requirement(&sp_view, "AC-2")["details"]["baselines"],
        json!(["low", "moderate", "high"])
    );
    for (request, identifier) in [("map-sp-ac-2", "AC-2"), ("map-sp-ac-2-1", "AC-2(1)")] {
        let (status, mapped) = call(
            &app,
            &format!("{sp80053}/mappings"),
            Some(&operator),
            Some(map(request, identifier)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{identifier}: {mapped}");
    }
    assert_eq!(
        call(
            &app,
            &format!("{sp80053}/mappings"),
            Some(&operator),
            Some(map("map-sp-ac", "AC"))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"requirement_is_section"})
        )
    );

    let hipaa = "/api/framework-packs/shipped/hipaa-security-rule/45cfr164c-2020";
    let (status, mapped) = call(
        &app,
        &format!("{hipaa}/mappings"),
        Some(&operator),
        Some(map("map-hipaa-std", "164.308(a)(1)(i)")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");
    assert_eq!(
        call(
            &app,
            &format!("{hipaa}/mappings"),
            Some(&operator),
            Some(map("map-hipaa-defs", "164.304"))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"requirement_is_section"})
        )
    );

    let (_, cmmc_view) = call(
        &app,
        "/api/framework-packs/shipped/cmmc/2.0-32cfr170/requirements",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        requirement(&cmmc_view, "AC.L2-3.1.1")["details"]["level"],
        "L2"
    );

    let (_, fedramp_view) = call(
        &app,
        "/api/framework-packs/shipped/fedramp/cr26-v33/requirements",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        requirement(&fedramp_view, "IVV-CSF-PCA")["details"]["riskClass"],
        "Rev5 (B,C,D)"
    );

    // A custom pack that borrows a shipped framework's id is not a pack whose codes we assigned.
    let custom = json!({
        "formatVersion": 2, "framework": "uk-cyber-essentials", "name": "Own checklist",
        "edition": "custom-1", "sourceNote": "Our own list.", "licenceNote": "Internal use.",
        "requirements": [{"identifier": "OWN-1", "title": "Keep the list current"}]
    });
    let (status, imported) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"import-own",
            "format":"json","content":custom.to_string()}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["pack"]["origin"], "custom");
    assert!(
        imported["pack"].get("assignedIdentifiers").is_none(),
        "{imported}"
    );
    let (status, list) = call(&app, PACKS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let assigned: Vec<&str> = list["packs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|pack| pack["assignedIdentifiers"] == true)
        .map(|pack| pack["origin"].as_str().unwrap())
        .collect();
    assert_eq!(assigned, ["shipped"], "{list}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn framework_pack_imports_validate_long_chain_and_enforce_body_limit() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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

    // 8,000 chained CSV requirements (~185 KiB, well under BODY_LIMIT_2M) validate and import cleanly.
    let mut csv = String::from("identifier,title,parent\nR0,Requirement 0,\n");
    for i in 1..8_000 {
        csv.push_str(&format!("R{i},Requirement {i},R{}\n", i - 1));
    }
    let body = |request_id: &str| {
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": request_id,
            "format": "csv",
            "framework": "chained-pack",
            "name": "Chained Pack",
            "edition": "1",
            "sourceNote": "Internal",
            "licenceNote": "Internal use",
            "content": csv,
        })
    };

    let (status, preview) = call(
        &app,
        &format!("{PACKS}/imports/preview"),
        Some(&operator),
        Some(body("preview-chain-8k")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["problems"], json!([]));
    assert_eq!(preview["requirements"].as_array().unwrap().len(), 8_000);

    let (status, imported) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&operator),
        Some(body("import-chain-8k")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["pack"]["framework"], "chained-pack");
    assert_eq!(imported["pack"]["requirementCount"], 1);

    // Payloads above BODY_LIMIT_2M are refused on both preview and import routes even when an
    // outer router raises the default body limit above 2 MiB, proving the explicit per-route
    // DefaultBodyLimit::max(limits::BODY_LIMIT_2M) layers enforce the cap rather than Axum's
    // implicit default.
    let wider_app = app.layer(DefaultBodyLimit::max(crate::limits::BODY_LIMIT_3M));
    let oversized = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "oversized-pack",
        "format": "json",
        "content": "x".repeat(crate::limits::BODY_LIMIT_2M + 1024),
    });
    assert!(oversized.to_string().len() > crate::limits::BODY_LIMIT_2M);
    assert!(oversized.to_string().len() < crate::limits::BODY_LIMIT_3M);
    for path in [
        format!("{PACKS}/imports/preview"),
        format!("{PACKS}/imports"),
    ] {
        assert_eq!(
            call(&wider_app, &path, Some(&operator), Some(oversized.clone())).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{path}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn publisher_files_import_as_custom_packs_with_the_publisher_notice() {
    use base64::Engine;
    use open_compliance_controls::framework_packs::publisher::fixtures;

    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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
    let body = |request_id: &str, publisher: &str, bytes: &[u8]| {
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": request_id,
            "format": "publisher",
            "publisher": publisher,
            "content": base64::engine::general_purpose::STANDARD.encode(bytes),
        })
    };

    let c5 = fixtures::c5_archive();
    let (status, preview) = call(
        &app,
        &format!("{PACKS}/imports/preview"),
        Some(&operator),
        Some(body("preview-c5", "bsi_c5", &c5)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["problems"], json!([]));
    assert_eq!(preview["framework"], "bsi-c5");
    assert_eq!(preview["edition"], "2026-en-1.0.2");
    assert_eq!(preview["requirements"].as_array().unwrap().len(), 5);

    for (request_id, publisher, bytes, framework, count) in [
        (
            "import-iso",
            "iso_iec_42001",
            fixtures::iso_42001_epub(),
            "iso-iec-42001",
            32,
        ),
        ("import-c5", "bsi_c5", c5.clone(), "bsi-c5", 3),
        (
            "import-isa",
            "vda_isa",
            fixtures::isa_workbook(),
            "vda-isa",
            4,
        ),
    ] {
        let (status, imported) = call(
            &app,
            &format!("{PACKS}/imports"),
            Some(&operator),
            Some(body(request_id, publisher, &bytes)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{imported}");
        assert_eq!(imported["pack"]["origin"], "custom");
        assert_eq!(imported["pack"]["framework"], framework);
        assert_eq!(imported["pack"]["requirementCount"], count);
        assert!(
            imported["pack"]["licenceNote"]
                .as_str()
                .unwrap()
                .contains("Read from the operator's own copy"),
            "{imported}"
        );
    }

    // A file that is not the publisher's names the part it could not read; bad base64 is malformed.
    let (status, preview) = call(
        &app,
        &format!("{PACKS}/imports/preview"),
        Some(&operator),
        Some(body("preview-wrong", "vda_isa", &c5)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(
        preview["problems"],
        json!([{"code": "unreadable_publisher_file", "line": null, "identifier": null, "field": "ISA workbook"}])
    );
    let mut broken = body("preview-broken", "bsi_c5", &c5);
    broken["content"] = json!("not base64!");
    let (status, preview) = call(
        &app,
        &format!("{PACKS}/imports/preview"),
        Some(&operator),
        Some(broken),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["problems"][0]["code"], "malformed_file");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn crosswalks_list_linked_requirements_and_their_controls_without_counting_them() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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
    let csf = "/api/framework-packs/shipped/nist-csf/2.0";
    let sp80053 = "/api/framework-packs/shipped/nist-sp-800-53/r5-5.2.0";
    for (path, request) in [(csf, "activate-csf"), (sp80053, "activate-53")] {
        let (status, body) = call(
            &app,
            &format!("{path}/activation"),
            Some(&operator),
            Some(activation(&workspace, request, true)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, created) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"control",
            "title":"Account lifecycle","objective":"Accounts are managed.","scope":"Production",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    let (status, mapped) = call(
        &app,
        &format!("{sp80053}/mappings"),
        Some(&operator),
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"map-ac2",
            "requirementIdentifier":"AC-2","controlId":control}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");

    // CSF PR.AA-01 lists SP 800-53 AC-2 with its control, and NIS2 (inactive) without any.
    let path = format!("{csf}/requirements/PR.AA-01/crosswalks");
    let (status, read) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let linked = read["linked"].as_array().unwrap();
    let ac2 = linked
        .iter()
        .find(|item| item["framework"] == "nist-sp-800-53" && item["identifier"] == "AC-2")
        .unwrap();
    assert_eq!(ac2["active"], true);
    assert_eq!(ac2["name"], "NIST SP 800-53 Rev. 5");
    assert_eq!(
        ac2["controls"],
        json!([{"controlId": control, "title": "Account lifecycle"}])
    );
    let source = &read["sources"][ac2["sources"][0].as_u64().unwrap() as usize];
    assert_eq!(source["publisher"], "NIST");
    assert!(linked.iter().any(|item| item["framework"] == "eu-nis2"
        && item["active"] == false
        && item["controls"] == json!([])));

    // The link never counts: PR.AA-01 itself still has no control.
    let (_, view) = call(&app, &format!("{csf}/requirements"), Some(&operator), None).await;
    assert_eq!(requirement(&view, "PR.AA-01")["state"], "no_control");

    // A requirement no crosswalk names lists nothing; unknown and inactive answer as elsewhere.
    let (status, none) = call(
        &app,
        &format!("{sp80053}/requirements/PM-32/crosswalks"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{none}");
    assert_eq!(
        (none["linked"].clone(), none["sources"].clone()),
        (json!([]), json!([]))
    );
    assert_eq!(
        call(
            &app,
            &format!("{csf}/requirements/XX-99/crosswalks"),
            Some(&operator),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &app,
            &format!("{ISO}/requirements/A.5.15/crosswalks"),
            Some(&operator),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&app, &path, Some(&reviewer), None).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
}

async fn delete_call(app: &axum::Router, path: &str, cookie: Option<&str>) -> (StatusCode, Value) {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, header},
    };
    use tower::ServiceExt;

    let mut request = Request::builder()
        .method(Method::DELETE)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unmapping_a_control_updates_readiness_preserves_closed_period_and_restores_on_undo() {
    use chrono::{Days, Utc};

    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let second_operator = sign_in(&pool, &app, &workspace, "second-operator", Role::Operator).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    // Import the same active custom pack in both workspaces so the cross-workspace check exercises
    // require_control and the write predicate rather than stopping at active_pack.
    let pack = "/api/framework-packs/custom/unmap-ops/2026";
    let csv =
        "identifier,title,parent\nS1,Section one,\nR1,Requirement one,S1\nR2,Requirement two,S1\n";
    for (ws, cookie, req) in [
        (&workspace, &operator, "import-unmap-pack"),
        (&foreign_workspace, &foreign, "import-foreign-unmap-pack"),
    ] {
        let (status, imported) = call(
            &app,
            &format!("{PACKS}/imports"),
            Some(cookie),
            Some(json!({
                "workspaceId": ws,
                "memberId": "operator",
                "requestId": req,
                "format": "csv",
                "content": csv,
                "framework": "unmap-ops",
                "name": "Unmap operations",
                "edition": "2026",
                "sourceNote": "Operator defined",
                "licenceNote": "Internal use"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{imported}");
    }

    // Create a control with current manual evidence so mapping it makes each requirement met.
    let (status, created) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "create-unmap-control",
            "title": "Change approval",
            "objective": "Approve changes before release.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    let control_row_id: i64 = control.parse().unwrap();

    sqlx::query(
        "INSERT INTO control_manual_evidence
            (workspace_id, control_id, control_revision, title, document_reference, document_digest,
             evidence_on, valid_until, submitted_by_member_id, request_id)
         VALUES ($1, $2, 1, 'Synthetic record', 'synthetic-record', $3,
                 (statement_timestamp() AT TIME ZONE 'UTC')::date - 30, NULL, 'operator', 'manual-unmap-1')",
    )
    .bind(&workspace)
    .bind(control_row_id)
    .bind(format!("sha256:{}", "a".repeat(64)))
    .execute(&pool)
    .await
    .unwrap();

    // Map both R1 and sibling R2 -> readiness climbs from 0 to 2 met of 2.
    let (status, before_readiness) =
        call(&app, &format!("{pack}/readiness"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{before_readiness}");
    assert_eq!(before_readiness["readiness"]["figure"]["met"], 0);
    assert_eq!(before_readiness["readiness"]["figure"]["applicable"], 2);

    let (status, mapped_r1) = call(
        &app,
        &format!("{pack}/mappings"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "map-r1",
            "requirementIdentifier": "R1",
            "controlId": control
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped_r1}");
    let mapping_r1_id = mapped_r1["mapping"]["id"].as_str().unwrap().to_owned();

    let (status, mapped_r2) = call(
        &app,
        &format!("{pack}/mappings"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "map-r2",
            "requirementIdentifier": "R2",
            "controlId": control
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped_r2}");

    // Activity recorded a map event for each mapping.
    let (status, map_activity) = call(
        &app,
        "/api/workspace/activity?kind=framework_requirement_mapped",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{map_activity}");
    let initial_map_events = map_activity["events"].as_array().unwrap();
    assert_eq!(initial_map_events.len(), 2, "{map_activity}");
    assert_eq!(initial_map_events[0]["controlId"], control);
    assert_eq!(initial_map_events[0]["controlRevision"], 1);

    // Backdate control, mappings, and manual evidence before a closed audit period ending 10 days ago.
    for (table, column) in [
        ("program_controls", "created_at"),
        ("framework_requirement_mappings", "mapped_at"),
        ("control_manual_evidence", "recorded_at"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET {column} = statement_timestamp() - make_interval(days => 40)
             WHERE workspace_id = $1"
        )))
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (status, initial_for_control) = call(
        &app,
        &format!("/api/framework-packs/controls/{control}/requirements"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_for_control}");
    let original_r1_mapped_at = initial_for_control["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["requirementIdentifier"] == "R1")
        .unwrap()["mappedAt"]
        .as_str()
        .unwrap()
        .to_owned();

    let today = Utc::now().date_naive();
    let closed_period: String = sqlx::query_scalar(
        "INSERT INTO audit_engagements
            (workspace_id, title, period_from, period_until, created_by_member_id, request_id,
             request_digest, framework_pack_id)
         VALUES ($1, 'Closed 2026 period', $2, $3, 'operator', 'closed-unmap-period',
                 sha256('closed-unmap-period'::bytea),
                 (SELECT p.id FROM framework_packs p
                  WHERE p.workspace_id = $1 AND p.framework = 'unmap-ops'))
         RETURNING id",
    )
    .bind(&workspace)
    .bind(today - Days::new(60))
    .bind(today - Days::new(9))
    .fetch_one(&pool)
    .await
    .unwrap();

    let (status, closed_before) = call(
        &app,
        &format!("{pack}/readiness?period={closed_period}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{closed_before}");
    assert_eq!(closed_before["readiness"]["figure"]["met"], 2);
    assert_eq!(closed_before["readiness"]["figure"]["percent"], 100);

    // Cross-workspace DELETE answers byte-identical 404 even when the foreign workspace holds the
    // same active pack; malformed control ID returns 400 and section returns 409.
    let unmap_path = format!("{pack}/mappings/R1/{control}");
    let missing_resp = delete_call(
        &app,
        &format!("{pack}/mappings/R1/999999999"),
        Some(&operator),
    )
    .await;
    assert_eq!(
        missing_resp,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    assert_eq!(
        delete_call(&app, &unmap_path, Some(&foreign)).await,
        missing_resp
    );
    assert_eq!(
        delete_call(
            &app,
            &format!("{pack}/mappings/R1/not-an-id"),
            Some(&operator)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        delete_call(
            &app,
            &format!("{pack}/mappings/S1/{control}"),
            Some(&operator)
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "requirement_is_section"})
        )
    );

    // Deactivating the pack refuses unmap with 409 pack_inactive, keeping both mappings intact.
    let (status, _) = call(
        &app,
        &format!("{pack}/activation"),
        Some(&operator),
        Some(activation(&workspace, "deactivate-unmap-pack", false)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        delete_call(&app, &unmap_path, Some(&operator)).await,
        (StatusCode::CONFLICT, json!({"error": "pack_inactive"}))
    );
    let (status, _) = call(
        &app,
        &format!("{pack}/activation"),
        Some(&operator),
        Some(activation(&workspace, "reactivate-unmap-pack", true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Unmapping R1 today ends only R1; sibling R2 survives and closed-period readiness is unchanged.
    let (status, removed) = delete_call(&app, &unmap_path, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(removed["mapping"]["id"], mapping_r1_id);
    assert_eq!(removed["mapping"]["requirementIdentifier"], "R1");
    assert_eq!(removed["mapping"]["controlId"], control);

    // A second unmap reports 404.
    assert_eq!(
        delete_call(&app, &unmap_path, Some(&operator)).await,
        missing_resp
    );

    // Control requirements, gap view, pack summary and today's readiness drop R1 while keeping R2.
    let (status, for_control) = call(
        &app,
        &format!("/api/framework-packs/controls/{control}/requirements"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{for_control}");
    let remaining_ids: Vec<&str> = for_control["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["requirementIdentifier"].as_str().unwrap())
        .collect();
    assert_eq!(remaining_ids, vec!["R2"]);

    let (status, gaps) = call(&app, &format!("{pack}/requirements"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{gaps}");
    assert_eq!(gaps["counts"], json!({"noControl": 1, "mapped": 1}));
    assert_eq!(requirement(&gaps, "R1")["state"], "no_control");
    assert_eq!(requirement(&gaps, "R2")["state"], "mapped");

    let (status, after_readiness) =
        call(&app, &format!("{pack}/readiness"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{after_readiness}");
    assert_eq!(after_readiness["readiness"]["figure"]["met"], 1);
    assert_eq!(after_readiness["readiness"]["figure"]["percent"], 50);

    // Historical readiness for the closed audit period still sees R1 and R2 as met.
    let (status, closed_after_unmap) = call(
        &app,
        &format!("{pack}/readiness?period={closed_period}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{closed_after_unmap}");
    assert_eq!(closed_after_unmap["readiness"]["figure"]["met"], 2);
    assert_eq!(closed_after_unmap["readiness"]["figure"]["percent"], 100);

    // Activity recorded the unmap event.
    let (status, unmap_activity) = call(
        &app,
        "/api/workspace/activity?kind=framework_requirement_unmapped",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unmap_activity}");
    let unmap_events = unmap_activity["events"].as_array().unwrap();
    assert_eq!(unmap_events.len(), 1, "{unmap_activity}");
    assert_eq!(unmap_events[0]["controlId"], control);
    assert_eq!(unmap_events[0]["controlRevision"], 1);

    // Revise the control to revision 2, then Undo / remap R1 as another operator: the original row
    // is re-opened in place (same id, mappedAt, controlRevision=1, mappedByMemberId="operator"),
    // with no duplicate row and a new map Activity event.
    sqlx::query(
        "INSERT INTO program_control_revisions
            (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         SELECT c.workspace_id, c.id, 2, jsonb_build_object(
                    'title', c.title, 'objective', c.objective, 'scope', c.scope,
                    'ownerMemberId', c.owner_member_id, 'applicability', c.applicability,
                    'nextReviewOn', c.next_review_on, 'evidenceCadence', c.evidence_cadence,
                    'evidenceInterval', c.evidence_interval),
                'second-operator', 'revise-unmap-control-2'
         FROM program_controls c WHERE c.workspace_id = $1 AND c.id = $2",
    )
    .bind(&workspace)
    .bind(control_row_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_manual_evidence
            (workspace_id, control_id, control_revision, title, document_reference, document_digest,
             evidence_on, valid_until, submitted_by_member_id, request_id)
         VALUES ($1, $2, 2, 'Synthetic record rev 2', 'synthetic-record-2', $3,
                 (statement_timestamp() AT TIME ZONE 'UTC')::date - 1, NULL, 'second-operator', 'manual-unmap-2')",
    )
    .bind(&workspace)
    .bind(control_row_id)
    .bind(format!("sha256:{}", "b".repeat(64)))
    .execute(&pool)
    .await
    .unwrap();

    let (status, remapped) = call(
        &app,
        &format!("{pack}/mappings"),
        Some(&second_operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "second-operator",
            "requestId": "undo-r1",
            "requirementIdentifier": "R1",
            "controlId": control
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{remapped}");
    assert_eq!(remapped["mapping"]["id"], mapping_r1_id);
    assert_eq!(remapped["mapping"]["mappedAt"], original_r1_mapped_at);
    assert_eq!(remapped["mapping"]["controlRevision"], 1);
    assert_eq!(remapped["mapping"]["mappedByMemberId"], "operator");

    let row_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings
         WHERE workspace_id = $1 AND control_id = $2",
    )
    .bind(&workspace)
    .bind(control_row_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row_count, 2,
        "undo must re-open R1 in place with no duplicate row"
    );

    let (status, remapped_readiness) =
        call(&app, &format!("{pack}/readiness"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{remapped_readiness}");
    assert_eq!(remapped_readiness["readiness"]["figure"]["met"], 2);

    let (status, closed_after_undo) = call(
        &app,
        &format!("{pack}/readiness?period={closed_period}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{closed_after_undo}");
    assert_eq!(closed_after_undo["readiness"]["figure"]["met"], 2);

    // Undo recorded a new map Activity event at the control's current revision (2).
    let (status, after_undo_activity) = call(
        &app,
        "/api/workspace/activity?kind=framework_requirement_mapped",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_undo_activity}");
    let after_undo_events = after_undo_activity["events"].as_array().unwrap();
    assert_eq!(after_undo_events.len(), 3, "{after_undo_activity}");
    assert_eq!(after_undo_events[0]["controlId"], control);
    assert_eq!(after_undo_events[0]["controlRevision"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn inactive_framework_requirements_preview_without_activating() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    // Default /requirements on an inactive shipped pack still refuses with 409 pack_inactive.
    assert_eq!(
        call(&app, &format!("{ISO}/requirements"), Some(&operator), None).await,
        (StatusCode::CONFLICT, json!({"error": "pack_inactive"}))
    );

    // ?preview=true returns the shipped pack's requirement tree without activating it.
    let (status, preview) = call(
        &app,
        &format!("{ISO}/requirements?preview=true"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["pack"]["active"], false);
    assert!(preview["pack"]["readiness"].is_null());
    assert!(preview["counts"]["noControl"].as_u64().unwrap() > 0);
    assert_eq!(preview["counts"]["mapped"], 0);
    let a515 = requirement(&preview, "A.5.15");
    assert_eq!(a515["state"], "no_control");
    assert!(a515["readiness"].is_null());
    assert_eq!(a515["controls"], json!([]));

    // The pack remains inactive in the workspace catalogue.
    let (status, list) = call(&app, PACKS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let iso_entry = list["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["framework"] == "iso-iec-27001")
        .unwrap();
    assert_eq!(iso_entry["active"], false);

    // A deactivated custom pack previews in its own workspace, and stays 404 in another workspace.
    let (status, imported) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "import-preview-custom",
            "format": "csv",
            "content": "identifier,title,parent\nS1,Section one,\nR1,First requirement,S1\n",
            "framework": "preview-custom",
            "edition": "2026",
            "name": "Preview Custom",
            "sourceNote": "Internal",
            "licenceNote": "Internal"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let custom_path = "/api/framework-packs/custom/preview-custom/2026";
    let (status, _) = call(
        &app,
        &format!("{custom_path}/activation"),
        Some(&operator),
        Some(activation(&workspace, "deactivate-preview-custom", false)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        call(
            &app,
            &format!("{custom_path}/requirements"),
            Some(&operator),
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, custom_preview) = call(
        &app,
        &format!("{custom_path}/requirements?preview=true"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{custom_preview}");
    assert_eq!(custom_preview["pack"]["active"], false);
    assert_eq!(
        requirement(&custom_preview, "R1")["title"],
        "First requirement"
    );
    assert_eq!(
        call(
            &app,
            &format!("{custom_path}/requirements?preview=true"),
            Some(&foreign),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}
