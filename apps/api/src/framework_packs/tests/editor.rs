use super::*;

const EDITOR: &str = "/api/framework-packs/editor";
const SOURCE: &str = "/api/framework-packs/editor?framework=sample";
const FIRST: &str = "/api/framework-packs/custom/sample/v1/requirements";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn custom_framework_draft_publication_and_history_are_workspace_scoped() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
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
    let foreign = sign_in(&pool, &app, &other, "operator", Role::Operator).await;
    let (status, created) = call(
        &app,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"create-control",
            "title":"Inspect sample logs","objective":"Review the sample log.","scope":"Sandbox",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = &created["control"]["id"];
    let mut input = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"draft","revision":0,"publish":false,
        "document":{"framework":"sample","name":"Sample checks","edition":"v1",
            "sourceNote":"Workspace exercise","licenceNote":"Internal use",
            "items":[{"identifier":"A","title":"Logs","section":true,"controlIds":[]},
                     {"identifier":"A.1","title":"Daily check","description":"Read the sample log each day.",
                      "parent":"A","section":false,"controlIds":[control]}]}
    });
    let missing = call(&app, SOURCE, Some(&foreign), None).await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let mut cross = input.clone();
    cross["workspaceId"] = json!(other);
    assert_eq!(
        call(&app, EDITOR, Some(&foreign), Some(cross)).await,
        missing
    );
    let mut too_long = input.clone();
    too_long["document"]["items"][0]["title"] = json!("x".repeat(161));
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(too_long)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, saved) = call(&app, EDITOR, Some(&operator), Some(input.clone())).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(call(&app, SOURCE, Some(&foreign), None).await, missing);
    assert_eq!(
        call(&app, FIRST, Some(&operator), None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, draft) = call(&app, SOURCE, Some(&operator), None).await;
    assert_eq!(draft["document"]["items"][1]["controlIds"][0], *control);
    input["publish"] = json!(true);
    input["requestId"] = json!("publish");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(input.clone()))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let mut taken = input.clone();
    taken["requestId"] = json!("taken");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(taken)).await.1["error"],
        "framework_id_taken"
    );
    input["revision"] = saved["revision"].clone();
    let mut invalid = input.clone();
    invalid["document"]["items"][0]["controlIds"] = json!([control]);
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(invalid)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, published) = call(&app, EDITOR, Some(&operator), Some(input.clone())).await;
    assert_eq!(status, StatusCode::OK, "{published}");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(input.clone())).await,
        (StatusCode::OK, published)
    );
    let mut changed = input.clone();
    changed["document"]["name"] = json!("Changed");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(changed)).await.1["error"],
        "request_id_reused"
    );
    let (_, copy) = call(&app, SOURCE, Some(&operator), None).await;
    assert_eq!(copy["baseEdition"], "v1");
    assert_eq!(copy["document"]["items"][1]["controlIds"][0], *control);
    input["revision"] = copy["revision"].clone();
    input["baseEdition"] = json!("v1");
    input["requestId"] = json!("publish-next");
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(input.clone()))
            .await
            .0,
        StatusCode::CONFLICT
    );
    input["document"]["edition"] = json!("v2");
    input["document"]["items"][1]["title"] = json!("Weekly check");
    input["document"]["items"][1]["controlIds"] = json!([]);
    let (status, next) = call(&app, EDITOR, Some(&operator), Some(input)).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    let (_, first) = call(&app, FIRST, Some(&operator), None).await;
    assert_eq!(first["superseded"], true);
    assert_eq!(requirement(&first, "A.1")["title"], "Daily check");
    assert_eq!(first["counts"]["mapped"], 1);
    let (_, second) = call(&app, &FIRST.replace("/v1/", "/v2/"), Some(&operator), None).await;
    assert_eq!(second["counts"]["mapped"], 0);
    assert_eq!(requirement(&second, "A.1")["title"], "Weekly check");
    let mappings = "/api/framework-packs/custom/sample/v1/mappings";
    let (status, error) = call(&app, mappings, Some(&operator), Some(json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"late-map","requirementIdentifier":"A.1","controlId":control
    }))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "pack_superseded");
    let unmap = format!("{mappings}/A.1/{}", control.as_str().unwrap());
    assert_eq!(
        delete_call(&app, &unmap, Some(&operator)).await,
        (status, error)
    );
    assert_eq!(delete_call(&app, &unmap, Some(&foreign)).await, missing);
    assert_eq!(first["pack"]["superseded"], true);
    let (_, linked) = call(
        &app,
        &format!(
            "/api/framework-packs/controls/{}/requirements",
            control.as_str().unwrap()
        ),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(linked["requirements"][0]["superseded"], true);

    // A chosen level goes on in the next edition while that has requirements of it, and ends otherwise.
    let mut levelled = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"levels-v1","revision":0,"publish":true,
        "document":{"framework":"cis-controls","name":"Synthetic safeguards","edition":"v1",
            "sourceNote":"Workspace exercise","licenceNote":"Internal use",
            "items":[{"identifier":"1","title":"First","section":false,"controlIds":[],"details":{"level":"IG1,IG2"}},
                     {"identifier":"2","title":"Second","section":false,"controlIds":[],"details":{"level":"IG2"}}]}
    });
    let mut publish = async |edition: &str, first_level: Value| {
        levelled["requestId"] = json!(format!("levels-{edition}"));
        levelled["document"]["edition"] = json!(edition);
        levelled["document"]["items"][0]["details"] = first_level;
        let (status, saved) = call(&app, EDITOR, Some(&operator), Some(levelled.clone())).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        levelled["revision"] = saved["revision"].clone();
        levelled["baseEdition"] = json!(edition);
        let path = format!("/api/framework-packs/custom/cis-controls/{edition}/requirements");
        let (_, read) = call(&app, &path, Some(&operator), None).await;
        (saved["levelEnded"].clone(), read["levels"].clone())
    };
    let (ended, levels) = publish("v1", json!({"level":"IG1,IG2"})).await;
    assert_eq!(ended, false);
    // Nothing belongs to the third group, so it is not offered.
    let offered = levels["options"].as_array().unwrap();
    assert_eq!(offered.len(), 2, "{levels}");
    for (level, expected) in [("IG3", StatusCode::BAD_REQUEST), ("IG1", StatusCode::OK)] {
        let (status, answer) = readiness::put_call(
            &app,
            "/api/framework-packs/custom/cis-controls/v1/level",
            &operator,
            json!({"level":level}),
        )
        .await;
        assert_eq!(status, expected, "{answer}");
    }
    let (ended, levels) = publish("v2", json!({"level":"IG1"})).await;
    assert_eq!(ended, false);
    assert_eq!(levels["chosen"]["level"], "IG1");
    let (ended, levels) = publish("v3", json!({"level":"IG2"})).await;
    assert_eq!(ended, true);
    assert_eq!(levels.get("chosen"), None);

    let mut scratch = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"typo","revision":0,"publish":false,
        "document":{"framework":"sampel","name":"Example","edition":"","sourceNote":"","licenceNote":"","items":[]}
    });
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(scratch.clone()))
            .await
            .0,
        StatusCode::OK
    );
    scratch["requestId"] = json!("discard");
    scratch["discard"] = json!(true);
    scratch["revision"] = json!(1);
    let mut foreign_discard = scratch.clone();
    foreign_discard["workspaceId"] = json!(other);
    assert_eq!(
        call(&app, EDITOR, Some(&foreign), Some(foreign_discard)).await,
        missing
    );
    assert_eq!(
        call(&app, EDITOR, Some(&operator), Some(scratch)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            "/api/framework-packs/editor?framework=sampel",
            Some(&operator),
            None
        )
        .await,
        missing
    );
    let events = sqlx::query_scalar::<_, String>(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND kind IN
         ('framework_draft_saved', 'framework_draft_discarded', 'framework_edition_published') ORDER BY id",
    )
        .bind(&workspace).fetch_all(&pool).await.unwrap();
    assert_eq!(
        events,
        [
            "framework_draft_saved",
            "framework_edition_published",
            "framework_edition_published",
            "framework_edition_published",
            "framework_edition_published",
            "framework_edition_published",
            "framework_draft_saved",
            "framework_draft_discarded"
        ]
    );
}
