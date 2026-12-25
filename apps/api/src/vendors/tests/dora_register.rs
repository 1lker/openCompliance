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

/// A contract reaches the register and its export with every fact it lacks named, a wrong LEI is
/// refused, and another workspace neither writes nor reads any of it.
pub(super) async fn keeps_its_facts_in_its_workspace(fx: &Fixture, foreign: &str, vendor: &Value) {
    let id = vendor["id"].as_str().unwrap();
    let contracts = format!("{VENDORS}/{id}/ict-contracts");
    let write = |workspace: &str, request: &str, extra: Value| {
        let mut body = json!({
            "workspaceId":workspace,"memberId":"priya","requestId":request,"expectedRevision":0
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let items = json!({"items":[{
        "reference":"=MSA-1","arrangement":"standalone","services":["S19"],
        "startsOn":"2025-02-01","isOpenEnded":true,"currency":"EUR","annualCost":48000,
        "supportsCritical":true,"noticeDays":90,"providerNoticeDays":90,"governingLaw":"IE",
        "serviceCountries":["IE","DE"],"storesData":true,"storageCountries":["IE"],
        "processingCountries":[],"reliance":"full"
    }]});

    let (_, elsewhere) = call(&fx.app, REGISTER, Some(foreign), None).await;
    let other = elsewhere["access"]["workspaceId"].as_str().unwrap();
    let body = write(other, "dora-foreign", items.clone());
    let hidden = put(&fx.app, &contracts, foreign, body.clone()).await;
    let absent = format!("{VENDORS}/999999999/ict-contracts");
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    assert_eq!(hidden, put(&fx.app, &absent, foreign, body).await);

    let body = write(&fx.workspace, "dora-contract", items);
    let (status, saved) = put(&fx.app, &contracts, &fx.operator, body).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let provider = |lei: &str| {
        write(
            &fx.workspace,
            "dora-provider",
            json!({"items":[{
                "person":"legal","codeType":"lei","code":lei,"country":"US","hasParent":false
            }]}),
        )
    };
    let path = format!("{VENDORS}/{id}/ict-provider");
    let wrong = put(
        &fx.app,
        &path,
        &fx.operator,
        provider("5493001KJTIIGC8Y1R13"),
    )
    .await;
    assert_eq!(wrong.0, StatusCode::BAD_REQUEST);
    let (status, saved) = put(
        &fx.app,
        &path,
        &fx.operator,
        provider("5493001KJTIIGC8Y1R12"),
    )
    .await;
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
        json!(["entity_lei", "entity_country", "entity_kind"])
    );
    let row = &register["vendors"][0];
    assert_eq!(row["id"], vendor["id"]);
    assert_eq!(row["missing"], json!(["legal_name"]));
    assert_eq!(row["contracts"][0]["missing"], json!(["data_sensitivity"]));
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
    let own = archive(fx.operator.clone()).await;
    // One row for each country of provision; the reference is no formula.
    for country in ["DE", "IE"] {
        let row = format!(
            "'=MSA-1,,5493001KJTIIGC8Y1R12,LEI,,S19 Cloud services: SaaS,2025-02-01,9999-12-31,,90,90,IE,{country},Yes,IE,,,Full reliance"
        );
        assert_eq!(own.matches(&row).count(), 1, "{country}");
    }
    assert!(own.contains("'=MSA-1,B_02.02.0170,Sensitiveness of the data"));
    assert!(!archive(foreign.to_owned()).await.contains("MSA-1"));
}
