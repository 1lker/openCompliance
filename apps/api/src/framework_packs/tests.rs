use std::path::Path;

use axum::http::StatusCode;
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

mod editor;
mod iso_sub_clauses;
mod official_headings_data;
mod official_headings_migration;
mod readiness;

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

fn decide(workspace: &str, request: &str, accept: bool, pairs: &[(&str, &str)]) -> Value {
    let suggestions: Vec<Value> = pairs
        .iter()
        .map(|(requirement, control)| {
            json!({"requirementIdentifier":requirement,"controlId":control})
        })
        .collect();
    json!({"workspaceId":workspace,"memberId":"operator","requestId":request,
        "accept":accept,"suggestions":suggestions})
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
        (format!("{ISO}/control-suggestions"), None),
        (
            format!("{ISO}/control-suggestions"),
            Some(decide(
                &workspace,
                "denied",
                true,
                &[("A.5.18", control.as_str())],
            )),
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
    assert_eq!(list["packs"].as_array().unwrap().len(), 34);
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
    assert_eq!(
        view["counts"],
        json!({"noControl":118,"mapped":0,"notApplicable":0})
    );
    // The catalogue counts requirements, not sections, so it agrees with the gap view.
    assert_eq!(view["pack"]["requirementCount"], 118);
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
    assert_eq!(
        view["counts"],
        json!({"noControl":117,"mapped":1,"notApplicable":0})
    );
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
    let (status, detail) = call(&app, &format!("{ISO}/readiness"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let iso = list["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pack| pack["framework"] == "iso-iec-27001" && pack["active"] == true)
        .unwrap();
    for part in ["controls", "checks", "policies", "evidenceDocuments"] {
        let report = &detail["readiness"][part];
        assert_eq!(
            iso["evidenceProgress"][part],
            json!({"met": report["met"], "total": report["total"]}),
            "{part}"
        );
    }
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

    // SOC 2 CC6.2 and CC6.3 are answered by starter controls that all answer A.5.18 too, so the
    // control mapped to them is suggested there. It counts for nothing until a person accepts it.
    const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";
    let suggestions = format!("{ISO}/control-suggestions");
    let post =
        async |path: String, body: Value| call(&app, &path, Some(&operator), Some(body)).await;
    let (status, _) = post(
        format!("{SOC2}/activation"),
        activation(&workspace, "activate-soc2", true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for (index, code) in ["CC6.2", "CC6.3"].iter().enumerate() {
        let (status, _) = post(
            format!("{SOC2}/mappings"),
            json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("map-soc2-{index}"),
                "requirementIdentifier":code,"controlId":control}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (status, offered) = call(&app, &suggestions, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{offered}");
    let pairs: Vec<(&str, &str)> = offered["suggestions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            assert_eq!(item["reason"]["basis"], "shared_starter_controls");
            assert_eq!(item["reason"]["identifiers"], json!(["CC6.2", "CC6.3"]));
            (
                item["requirementIdentifier"].as_str().unwrap(),
                item["controlId"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(pairs, [("A.5.18", control.as_str())]);
    assert_eq!(offered["withoutControl"], 117);
    assert_eq!(offered["withoutSuggestion"], 116);
    let (_, view) = call(&app, &format!("{ISO}/requirements"), Some(&operator), None).await;
    assert_eq!(requirement(&view, "A.5.18")["state"], "no_control");
    // One pair that is not suggested refuses the whole request, and nothing is mapped.
    let conflict = (
        StatusCode::CONFLICT,
        json!({"error":"suggestion_already_decided"}),
    );
    let both = [("A.5.18", control.as_str()), ("A.5.19", control.as_str())];
    assert_eq!(
        post(
            suggestions.clone(),
            decide(&workspace, "accept-both", true, &both)
        )
        .await,
        conflict
    );
    let accept = decide(&workspace, "accept", true, &both[..1]);
    for expected in [StatusCode::CREATED, StatusCode::OK] {
        let (status, decided) = post(suggestions.clone(), accept.clone()).await;
        assert_eq!(status, expected, "{decided}");
        assert_eq!(decided["decided"], 1);
    }
    assert_eq!(
        post(
            suggestions.clone(),
            decide(&workspace, "accept", false, &both[..1])
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let (_, view) = call(&app, &format!("{ISO}/requirements"), Some(&operator), None).await;
    let accepted = &requirement(&view, "A.5.18")["controls"][0];
    assert_eq!(accepted["controlId"], control);
    assert_eq!(accepted["mappedByMemberId"], "operator");
    // A mapping somebody removed is not suggested again.
    let request = axum::http::Request::delete(format!("{ISO}/mappings/A.5.18/{control}"))
        .header("cookie", &operator)
        .header("origin", ORIGIN)
        .body(axum::body::Body::empty())
        .unwrap();
    let removed = tower::ServiceExt::oneshot(app.clone(), request)
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::OK);
    let (_, offered) = call(&app, &suggestions, Some(&operator), None).await;
    assert_eq!(offered["suggestions"], json!([]));

    // A dismissed suggestion is not offered again and maps nothing.
    let second = second["control"]["id"].as_str().unwrap();
    for (index, code) in ["CC6.2", "CC6.3"].iter().enumerate() {
        let (status, _) = post(
            format!("{SOC2}/mappings"),
            json!({"workspaceId":workspace,"memberId":"operator","requestId":format!("map-second-{index}"),
                "requirementIdentifier":code,"controlId":second}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let dismiss = decide(&workspace, "dismiss", false, &[("A.5.18", second)]);
    assert_eq!(
        post(suggestions.clone(), dismiss).await.0,
        StatusCode::CREATED
    );
    let (_, activity) = call(
        &app,
        "/api/workspace/activity?kind=control_suggestion_dismissed",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(activity["events"].as_array().unwrap().len(), 1);
    assert_eq!(activity["events"][0]["controlId"], second);
    let (_, offered) = call(&app, &suggestions, Some(&operator), None).await;
    assert_eq!(offered["suggestions"], json!([]));
    let (_, view) = call(&app, &format!("{ISO}/requirements"), Some(&operator), None).await;
    assert_eq!(requirement(&view, "A.5.18")["state"], "no_control");
    assert_eq!(
        post(
            suggestions.clone(),
            decide(&workspace, "accept-late", true, &[("A.5.18", second)])
        )
        .await,
        conflict
    );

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
    assert_eq!(
        custom_view["counts"],
        json!({"noControl":29,"mapped":0,"notApplicable":0})
    );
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
    assert_eq!(
        view["counts"],
        json!({"noControl":1,"mapped":2,"notApplicable":0})
    );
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
                new_digest: "efc309407348e1ab9db66e7d5ca8b0a2e7470503bf7eda314d0350b95ada1884",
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

        let linked = iso_sub_clauses::seed(&pool).await;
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
        iso_sub_clauses::check(&app, &legacy_op, linked).await;
    })
    .await;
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
    // same active pack; malformed control ID returns 400, and a section without a mapping answers like any other.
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
        missing_resp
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
    assert_eq!(
        gaps["counts"],
        json!({"noControl":1,"mapped":1,"notApplicable":0})
    );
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
