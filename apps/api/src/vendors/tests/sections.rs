use super::{questions::call_method, *};
use axum::http::Method;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_sections_hide_foreign_vendors_and_reject_foreign_references() {
    let fx = fixture(None).await;
    let other = fixture(None).await;
    let vendor = fx.create("vendor", "Analytics", "none", "none").await;
    let id = vendor["id"].as_str().unwrap();
    let body = |workspace: &str, items: Value| {
        json!({
            "workspaceId":workspace,"memberId":"priya","requestId":"save","expectedRevision":0,"items":items
        })
    };
    for section in ["services", "subprocessors", "agreements", "stakeholders"] {
        for method in [Method::GET, Method::PUT] {
            let request = (method == Method::PUT).then(|| body(&other.workspace, json!([])));
            let foreign = call_method(
                &other.app,
                method.clone(),
                &format!("{VENDORS}/{id}/{section}"),
                Some(&other.operator),
                request.clone(),
            )
            .await;
            let missing = call_method(
                &other.app,
                method,
                &format!("{VENDORS}/{}/{section}", i64::MAX),
                Some(&other.operator),
                request,
            )
            .await;
            assert_eq!(foreign.0, StatusCode::NOT_FOUND, "{section}");
            assert_eq!(foreign, missing, "{section}");
        }
    }

    sign_in(
        &other.pool,
        &other.app,
        &other.workspace,
        "elsewhere",
        Role::Operator,
    )
    .await;
    let foreign_file = other.document_version("Foreign").await;
    for (section, items) in [
        (
            "agreements",
            json!([{"kind":"dpa","title":"Processing","file":foreign_file}]),
        ),
        (
            "stakeholders",
            json!([{"role":"security_contact","memberId":"elsewhere"}]),
        ),
    ] {
        let path = format!("{VENDORS}/{id}/{section}");
        let result = call_method(
            &fx.app,
            Method::PUT,
            &path,
            Some(&fx.operator),
            Some(body(&fx.workspace, items)),
        )
        .await;
        assert_eq!(result.0, StatusCode::NOT_FOUND, "{result:?}");
        let (status, section) = call(&fx.app, &path, Some(&fx.operator), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(section["revision"], 0);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retrying_a_replaced_agreement_never_restores_the_old_renewal() {
    let fx = fixture(None).await;
    let vendor = fx.create("vendor", "Analytics", "none", "none").await;
    let path = format!("{VENDORS}/{}/agreements", vendor["id"].as_str().unwrap());
    let save = |body| call_method(&fx.app, Method::PUT, &path, Some(&fx.operator), Some(body));
    let file = fx.document_version("Contract").await;
    let original = json!({
        "workspaceId":fx.workspace, "memberId":"priya", "requestId":"first", "expectedRevision":0,
        "items":[{"kind":"msa","title":"Hosting","file":file,"renewalOn":fx.today}]
    });
    let (status, first) = save(original.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let renewals = |work: Value| {
        work["groups"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|group| group["items"].as_array().unwrap())
            .filter(|item| {
                item["kind"] == "vendor_agreement_renewal" && item["parentId"] == vendor["id"]
            })
            .count()
    };
    let work = || call(&fx.app, "/api/my-work", Some(&fx.operator), None);
    assert_eq!(renewals(work().await.1), 1);
    let mut clear = json!({
        "workspaceId":fx.workspace,"memberId":"priya","requestId":"clear","expectedRevision":0,"items":[]
    });
    assert_eq!(save(clear.clone()).await.0, StatusCode::CONFLICT);
    clear["expectedRevision"] = json!(1);
    assert_eq!(save(clear).await.0, StatusCode::OK);
    let (status, replayed) = save(original).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["items"], first["items"]);
    assert_eq!(replayed["revision"], 1);
    assert_eq!(renewals(work().await.1), 0);
}
