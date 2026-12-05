use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn framework_references_preserve_scope_canonical_identity_and_control_history() {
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
    let alternate = sign_in(&pool, &app, &workspace, "alternate", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let mut definition = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"control",
        "title":"Change approval","objective":"Review releases before deployment.",
        "scope":"Production","ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
    });
    let (status, created) = call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap();
    let path = format!("{CONTROLS}/{id}/framework-references");
    let mut citation = json!({
        "workspaceId":workspace,"memberId":"operator","expectedRevision":1,
        "framework":"soc2","edition":"2022-Revised","referenceCode":"cc6.1"
    });
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&app, &path, None, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, refused) in [
        (&reviewer, &wrong_role),
        (&tester, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &path, Some(cookie), None).await, *refused);
        assert_eq!(
            call(&app, &path, Some(cookie), Some(citation.clone())).await,
            *refused
        );
    }
    let mut foreign_body = citation.clone();
    foreign_body["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &path, Some(&foreign), Some(foreign_body)).await,
        hidden
    );
    assert_eq!(
        call(&app, &path, Some(&alternate), Some(citation.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let invalid = (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}));
    for (field, value) in [
        ("edition", json!("2022 wording")),
        ("edition", json!("a".repeat(33))),
        ("referenceCode", json!("https://example.com/a")),
        ("referenceCode", json!("A..5")),
        ("referenceCode", json!("a".repeat(65))),
        ("framework", json!("unknown")),
    ] {
        let mut rejected = citation.clone();
        rejected[field] = value;
        assert_eq!(
            call(&app, &path, Some(&operator), Some(rejected)).await,
            invalid
        );
    }
    assert_eq!(
        call(&app, &format!("{path}?before=0"), Some(&operator), None).await,
        invalid
    );

    let mut canonical = citation.clone();
    canonical["edition"] = json!("2022-revised");
    canonical["referenceCode"] = json!("CC6.1");
    let (first, second) = tokio::join!(
        call(&app, &path, Some(&operator), Some(citation.clone())),
        call(&app, &path, Some(&operator), Some(canonical)),
    );
    assert!(
        matches!(
            (first.0, second.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{first:?} {second:?}"
    );
    assert_eq!(first.1, second.1);
    let original = &first.1["reference"];
    assert_eq!(original["edition"], "2022-revised");
    assert_eq!(original["referenceCode"], "CC6.1");
    assert_eq!(original["controlRevision"], 1);
    assert_eq!(original["mappedByMemberId"], "operator");
    assert!(DateTime::parse_from_rfc3339(original["mappedAt"].as_str().unwrap()).is_ok());
    assert!(original.get("result").is_none() && original.get("description").is_none());

    definition["requestId"] = json!("edit");
    definition["expectedRevision"] = json!(1);
    definition["scope"] = json!("Production and staging");
    let revision_path = format!("{CONTROLS}/{id}/revisions");
    let (status, revised) = call(&app, &revision_path, Some(&operator), Some(definition)).await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["control"]["revision"], 2);
    let mut retry = citation.clone();
    retry["memberId"] = json!("alternate");
    let (status, replay) = call(&app, &path, Some(&alternate), Some(retry)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["access"]["memberId"], "alternate");
    assert_eq!(&replay["reference"], original);
    let mut stale = citation.clone();
    stale["referenceCode"] = json!("CC6.2");
    assert_eq!(
        call(&app, &path, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );

    citation["expectedRevision"] = json!(2);
    let mut history = vec![original.clone()];
    for (framework, reference_code) in [
        ("soc2", "CC6.1"),
        ("iso27001", "A.5.1"),
        ("nist_csf", "GV.OC-01"),
        ("cis_controls", "5.1"),
    ] {
        citation["framework"] = json!(framework);
        citation["referenceCode"] = json!(reference_code);
        let (status, attached) = call(&app, &path, Some(&operator), Some(citation.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{attached}");
        assert_eq!(attached["reference"]["framework"], framework);
        assert_eq!(attached["reference"]["controlRevision"], 2);
        assert_ne!(attached["reference"]["id"], original["id"]);
        history.insert(0, attached["reference"].clone());
    }
    let (status, page) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["references"], json!(history));
    assert_eq!(page["access"], first.1["access"]);
    assert!(page["nextBefore"].is_null());

    sqlx::query(
        "INSERT INTO control_framework_references
             (workspace_id,control_id,control_revision,framework,edition,reference_code,mapped_by_member_id)
         SELECT $1,$2,2,'cis_controls','fixture','SYNTHETIC-' || n,'operator'
         FROM generate_series(1,26) n",
    )
    .bind(&workspace)
    .bind(id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (_, first_page) = call(&app, &path, Some(&operator), None).await;
    let references = first_page["references"].as_array().unwrap();
    let before = first_page["nextBefore"].as_str().unwrap();
    assert_eq!(references.len(), 30);
    assert_eq!(references.last().unwrap()["id"], before);
    let older_path = format!("{path}?before={before}");
    assert_eq!(call(&app, &older_path, Some(&foreign), None).await, hidden);
    let (_, older) = call(&app, &older_path, Some(&operator), None).await;
    assert_eq!(older["references"], json!([original]));
    assert!(older["nextBefore"].is_null());

    crate::members::codes::revoke(&pool, &workspace, "operator")
        .await
        .unwrap();
    assert_eq!(
        call(&app, &path, Some(&operator), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, retained) = call(&app, &older_path, Some(&alternate), None).await;
    assert_eq!(retained["references"], json!([original]));
}
