//! The DORA register of information, checked from the workspace isolation test of the vendors.

use axum::http::Method;

use super::*;

const REGISTER: &str = "/api/vendors/dora-register";

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(Method::PUT)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// A contract reaches the register and its export with every fact it lacks named, a wrong LEI and
/// a person's number are refused, a function a contract names stays, and another workspace neither
/// writes nor reads any of it. A contract names only companies and branches the register keeps.
/// Contracts whose lists multiply into too many rows get no download.
pub(super) async fn keeps_its_facts_in_its_workspace(fx: &Fixture, foreign: &str, vendor: &Value) {
    let id = vendor["id"].as_str().unwrap();
    let contracts = format!("{VENDORS}/{id}/ict-contracts");
    let functions = format!("{REGISTER}/functions");
    let at = |revision: i32, workspace: &str, request: &str, extra: Value| {
        let mut body = json!({
            "workspaceId":workspace,"memberId":"priya","requestId":request,
            "expectedRevision":revision
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let write = |workspace: &str, request: &str, extra: Value| at(0, workspace, request, extra);
    let contract = |reference: &str, arrangement: &str, overarching: Value, cost: Value| {
        json!({
            "reference":reference,"arrangement":arrangement,"overarchingReference":overarching,
            "services":["S19"],"startsOn":"2025-02-01","isOpenEnded":true,"currency":"EUR",
            "annualCost":cost,"supportsCritical":false,"serviceCountries":[],
            "storageCountries":[],"processingCountries":[]
        })
    };
    let named = |number: i32| {
        json!({"items":[{
            "reference":"=MSA-1","arrangement":"standalone","services":["S19"],
            "startsOn":"2025-02-01","isOpenEnded":true,"currency":"EUR","annualCost":48000,
            "functions":[number],"supportsCritical":false,"noticeDays":90,"providerNoticeDays":90,"governingLaw":"IE",
            "serviceCountries":["IE","DE"],"storesData":true,"storageCountries":["IE"],
            "processingCountries":[],"reliance":"full",
            "substitutability":"easy","isAudited":false,"hasExitPlan":true,"reintegration":"difficult",
            "impact":"high","alternatives":"no"
        }, contract("MSA-2", "overarching", Value::Null, Value::Null),
           contract("MSA-2a", "subsequent", json!("MSA-2"), json!(5))]})
    };

    let (_, elsewhere) = call(&fx.app, REGISTER, Some(foreign), None).await;
    let other = elsewhere["access"]["workspaceId"].as_str().unwrap();
    let body = write(other, "dora-foreign", json!({"items":[]}));
    let hidden = put(&fx.app, &contracts, foreign, body.clone()).await;
    let absent = format!("{VENDORS}/999999999/ict-contracts");
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    assert_eq!(hidden, put(&fx.app, &absent, foreign, body).await);

    // A number is given by the server, and only functions of this workspace can be named.
    let payments = |number: Option<i32>, criticality: &str| {
        json!({"items":[{
            "number":number,"name":"Payments","isSupport":true,"criticality":criticality,
            "assessedOn":"2025-01-15","recoveryTimeHours":4,"recoveryPointHours":0,"impact":"high"
        }]})
    };
    let body = write(other, "dora-foreign-functions", payments(None, "no"));
    let (status, saved) = put(&fx.app, &functions, foreign, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let body = write(&fx.workspace, "dora-contract", named(1));
    let (status, _) = put(&fx.app, &contracts, &fx.operator, body.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let first = write(&fx.workspace, "dora-functions", payments(None, "yes"));
    let (status, saved) = put(&fx.app, &functions, &fx.operator, first).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["items"][0]["number"], 1);
    let (status, saved) = put(&fx.app, &contracts, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let none = at(1, &fx.workspace, "dora-no-functions", json!({"items":[]}));
    let (status, refused) = put(&fx.app, &functions, &fx.operator, none).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "dora_function_in_use", "{refused}");
    let provider = |revision: i32, person: &str, kind: &str, code: &str| {
        let mut body = write(
            &fx.workspace,
            &format!("dora-provider-{revision}"),
            json!({"items":[{
                "person":person,"codeType":kind,"code":code,"country":"US","hasParent":false
            }]}),
        );
        body["expectedRevision"] = json!(revision);
        body
    };
    let path = format!("{VENDORS}/{id}/ict-provider");
    for (person, kind, code) in [
        ("legal", "lei", "5493001KJTIIGC8Y1R13"),
        // Revisions are kept, so a person's number never enters one.
        ("individual", "nin", "85073003328"),
    ] {
        let body = provider(0, person, kind, code);
        let (status, _) = put(&fx.app, &path, &fx.operator, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind}");
    }
    let body = provider(0, "legal", "euid", "US123");
    let (status, saved) = put(&fx.app, &path, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (_, register) = call(&fx.app, REGISTER, Some(&fx.operator), None).await;
    assert_eq!(
        register["vendors"][0]["missing"],
        json!(["legal_name", "provider_lei"])
    );
    let body = provider(1, "legal", "lei", "5493001KJTIIGC8Y1R12");
    let (status, saved) = put(&fx.app, &path, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let entity = write(
        &fx.workspace,
        "dora-entity",
        json!({"entity":{"name":"Example Payments"}}),
    );
    let (status, saved) = put(&fx.app, &format!("{REGISTER}/entity"), &fx.operator, entity).await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let (status, register) = call(&fx.app, REGISTER, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{register}");
    assert_eq!(
        register["entityMissing"],
        json!([
            "entity_lei",
            "entity_country",
            "entity_kind",
            "total_assets"
        ])
    );
    let row = &register["vendors"][0];
    assert_eq!(row["id"], vendor["id"]);
    assert_eq!(row["missing"], json!(["legal_name"]));
    // The function answers whether the contract supports a critical one, not the contract.
    assert_eq!(row["contracts"][0]["supportsCritical"], true);
    assert_eq!(
        row["contracts"][0]["missing"],
        json!(["data_processing", "data_sensitivity", "subcontractors"])
    );
    assert_eq!(register["functions"][0]["missing"], json!([]));
    assert_eq!(register["functions"][0]["contracts"], 1);
    // The cost stands on the contract that belongs to it.
    assert_eq!(row["contracts"][1]["missing"], json!(["functions"]));
    let (_, elsewhere) = call(&fx.app, REGISTER, Some(foreign), None).await;
    assert_eq!(elsewhere["vendors"], json!([]));
    assert_eq!(elsewhere["entityRevision"], 0);

    let archive = |cookie: String| async move {
        let request = Request::get(format!("{REGISTER}/export"))
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let response = fx.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        // The archive stores its files as they are, so their rows read as text.
        String::from_utf8_lossy(&bytes).into_owned()
    };
    // The same company behind another vendor: one row, with the costs of both.
    let twin = fx.create("dora-twin", "Dora twin", "none", "none").await;
    let twin = format!("{VENDORS}/{}", twin["id"].as_str().unwrap());
    let body = provider(0, "legal", "lei", "5493001KJTIIGC8Y1R12");
    let (status, saved) = put(&fx.app, &format!("{twin}/ict-provider"), &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let twin = format!("{twin}/ict-contracts");
    let items = json!({"items":[contract("MSA-3", "standalone", Value::Null, json!(5))]});
    let body = write(&fx.workspace, "dora-twin-contract", items);
    let (status, saved) = put(&fx.app, &twin, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    // A subcontractor stands in the chain of its contract, and its recipient cannot leave the list.
    let path = format!("{VENDORS}/{id}/ict-subcontractors");
    let subcontractor = |name: &str, code: &str, recipients: Value, parent: Value| {
        json!({
            "name":name,"contracts":["=MSA-1"],"services":["S19"],
            "servesVendor":true,"recipients":recipients,
            "provider":{
                "person":"legal","codeType":"euid","code":code,"country":"IE","hasParent":true,
                "parentCodeType":"euid","parentCode":"IE9","parentName":parent,"parentCountry":"IE"
            }
        })
    };
    let hosting =
        |recipients: Value| subcontractor("Hosting", "IE1", recipients, json!("Parent Group"));
    // Its parent's name stands in the other record.
    let cooling = subcontractor("Cooling", "IE2", json!(["Hosting"]), Value::Null);
    for (items, expected) in [
        (json!([cooling.clone()]), StatusCode::CONFLICT),
        (
            json!([hosting(json!(["Cooling"])), cooling.clone()]),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let body = write(&fx.workspace, "dora-chain", json!({"items":items}));
        let (status, refused) = put(&fx.app, &path, &fx.operator, body).await;
        assert_eq!(status, expected, "{refused}");
    }
    let body = write(other, "dora-foreign-chain", json!({"items":[]}));
    let hidden = put(&fx.app, &path, foreign, body.clone()).await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    let absent = format!("{VENDORS}/999999999/ict-subcontractors");
    assert_eq!(hidden, put(&fx.app, &absent, foreign, body).await);
    let items = json!({"items":[cooling, hosting(json!([]))]});
    let body = write(&fx.workspace, "dora-chain", items);
    let (status, saved) = put(&fx.app, &path, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let own = archive(fx.operator.clone()).await;
    for row in [
        // The key takes no empty cell, so the direct provider is its own recipient.
        "'=MSA-1,S19,5493001KJTIIGC8Y1R12,LEI,1,5493001KJTIIGC8Y1R12,",
        "'=MSA-1,S19,IE1,EUID,2,5493001KJTIIGC8Y1R12,LEI",
        "'=MSA-1,S19,IE2,EUID,2,5493001KJTIIGC8Y1R12,LEI",
        "'=MSA-1,S19,IE2,EUID,3,IE1,EUID",
        // The parent of both has one row of its own.
        "IE9,EUID,,,Parent Group,Parent Group,\"Legal person",
    ] {
        assert_eq!(own.matches(row).count(), 1, "{row}");
    }
    // One row for each country of provision; the reference is no formula.
    for country in ["DE", "IE"] {
        let row = format!(
            "'=MSA-1,,5493001KJTIIGC8Y1R12,LEI,F1,S19,2025-02-01,9999-12-31,,90,90,IE,{country},Yes,IE,,,Full reliance"
        );
        assert_eq!(own.matches(&row).count(), 1, "{country}");
    }
    for row in [
        "F1,support functions,Payments,,Yes,,2025-01-15,4,0,High",
        "'=MSA-1,5493001KJTIIGC8Y1R12,LEI,S19,Easily substitutable,,9999-12-31,Yes,Difficult,High,No,",
    ] {
        assert!(own.contains(row), "{row}");
    }
    let costs = ",US,EUR,48010,5493001KJTIIGC8Y1R12,LEI";
    assert_eq!(own.matches(costs).count(), 1);
    assert!(own.contains("'=MSA-1,B_02.02.0170,Sensitiveness of the data"));
    assert!(!archive(foreign.to_owned()).await.contains("MSA-1"));

    // The subcontractors follow a contract's new reference.
    let mut renamed = named(1);
    renamed["items"][0]["reference"] = json!("MSA-1b");
    renamed["items"][0]["renamedFrom"] = json!("=MSA-1");
    renamed["items"][0]["processesData"] = json!(false);
    let body = at(1, &fx.workspace, "dora-renamed", renamed);
    let (status, saved) = put(&fx.app, &contracts, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (_, saved) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(saved["revision"], 2);
    assert_eq!(saved["items"][0]["contracts"], json!(["MSA-1b"]));

    // No processing is an answer of its own: the key takes no empty cell.
    let own = archive(fx.operator.clone()).await;
    assert!(own.contains("IE,DE,Yes,IE,Not Applicable,,Full reliance"));

    // Costs in two currencies have no total, and the register says so.
    let mut dollars = contract("MSA-3", "standalone", Value::Null, json!(5));
    dollars["currency"] = json!("USD");
    let body = at(1, &fx.workspace, "dora-dollars", json!({"items":[dollars]}));
    let (status, saved) = put(&fx.app, &twin, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (_, mixed) = call(&fx.app, REGISTER, Some(&fx.operator), None).await;
    for vendor in mixed["vendors"].as_array().unwrap() {
        let missing = vendor["missing"].as_array().unwrap();
        assert!(missing.contains(&json!("provider_currency")), "{vendor}");
    }

    // The provider is another company of the group, and a branch of the entity uses its contract.
    let group = format!("{REGISTER}/group");
    let unit = |number: Option<i32>, parent: Option<i32>| {
        json!({
            "number":number,"name":"Group IT","isBranch":false,"code":"5493001KJTIIGC8Y1R12",
            "country":"IE","kind":"intra_group_provider",
            "place":{"isUltimateParent":false,"parent":parent}
        })
    };
    let branch = json!({
        "name":"Oslo","isBranch":true,"code":"OSLO-1","country":"NO",
        "place":{"isUltimateParent":false,"parent":0}
    });
    let units = json!({"items":[unit(None, Some(0)), branch.clone()]});
    let body = write(other, "dora-foreign-group", units.clone());
    let (status, saved) = put(&fx.app, &group, foreign, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let mut linked = contract("MSA-3", "standalone", Value::Null, json!(5));
    linked["signedBy"] = json!(1);
    linked["users"] = json!([2]);
    linked["linkedContracts"] = json!(["MSA-1b"]);
    let linked = at(2, &fx.workspace, "dora-linked", json!({"items":[linked]}));
    // Only companies and branches of this workspace can be named.
    let (status, _) = put(&fx.app, &twin, &fx.operator, linked.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body = write(&fx.workspace, "dora-group", units);
    let (status, saved) = put(&fx.app, &group, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (status, saved) = put(&fx.app, &twin, &fx.operator, linked).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let mut named_branch = branch;
    named_branch["number"] = json!(2);
    let mut same_code = named_branch.clone();
    same_code["code"] = json!("5493001kjtiigc8y1r12");
    for (items, expected) in [
        (json!([unit(Some(1), Some(1))]), StatusCode::CONFLICT),
        (
            json!([unit(Some(1), Some(1)), named_branch]),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!([unit(Some(1), Some(0)), same_code]),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let body = at(
            1,
            &fx.workspace,
            "dora-group-refused",
            json!({"items":items}),
        );
        let (status, refused) = put(&fx.app, &group, &fx.operator, body).await;
        assert_eq!(status, expected, "{refused}");
    }
    let body = at(
        1,
        &fx.workspace,
        "dora-entity-top",
        json!({"entity":{
            "name":"Example Payments","lei":"549300EXAMPLEPAY0045",
            "place":{"isUltimateParent":true,"parent":null}
        }}),
    );
    let (status, saved) = put(&fx.app, &format!("{REGISTER}/entity"), &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let own = archive(fx.operator.clone()).await;
    for row in [
        "OSLO-1,549300EXAMPLEPAY0045,Oslo,NO",
        "MSA-3,MSA-1b",
        "MSA-3,5493001KJTIIGC8Y1R12\r\n",
        "MSA-3,549300EXAMPLEPAY0045,The financial entity making use of the ICT service(s) is a branch of a financial entity,OSLO-1",
        "5493001KJTIIGC8Y1R12,Group IT,IE,non-financial entity: ICT intra-group service provider",
    ] {
        assert!(own.contains(row), "{row}");
    }
    let (_, elsewhere) = call(&fx.app, REGISTER, Some(foreign), None).await;
    assert_eq!(elsewhere["group"][0]["isInUse"], false);

    // Each takes 19 services times every country, over 4,000 rows: together more than one download.
    let services: Vec<_> = (1..=19).map(|kind| format!("S{kind:02}")).collect();
    let large: Vec<_> = (0..45)
        .map(|index| {
            let mut large = contract(&format!("L-{index}"), "standalone", Value::Null, json!(5));
            large["services"] = json!(services);
            large["functions"] = json!([1]);
            large["serviceCountries"] = register["countries"].clone();
            large
        })
        .collect();
    let body = at(2, &fx.workspace, "dora-large", json!({"items":large}));
    let (status, saved) = put(&fx.app, &contracts, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let path = format!("{REGISTER}/export");
    let (status, refused) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused["error"], "export_too_large", "{refused}");
}
