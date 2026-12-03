use chrono::Days;

use super::*;

fn state_of(page: &Value, id: &str) -> (bool, bool) {
    let control = page["controls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|control| control["id"] == id)
        .unwrap();
    (
        control["reviewOverdue"].as_bool().unwrap(),
        control["hasEvidence"].as_bool().unwrap(),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_list_reports_overdue_review_and_current_revision_evidence() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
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
    let today: NaiveDate = sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    let create = |title: &str, review: NaiveDate| {
        json!({
            "workspaceId":workspace,"memberId":"operator","requestId":title,
            "title":title,"objective":"Synthetic objective.","scope":"Synthetic scope",
            "ownerMemberId":"operator","applicability":"applicable",
            "nextReviewOn":review.to_string()
        })
    };
    let mut ids = Vec::new();
    for (title, review) in [
        ("overdue", today.checked_sub_days(Days::new(1)).unwrap()),
        ("due-today", today),
        ("later", today.checked_add_days(Days::new(30)).unwrap()),
        ("evidenced", today.checked_add_days(Days::new(30)).unwrap()),
    ] {
        let (status, saved) =
            call(&app, CONTROLS, Some(&operator), Some(create(title, review))).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        ids.push(saved["control"]["id"].as_str().unwrap().to_owned());
    }
    let [overdue, due_today, later, evidenced] = &ids[..] else {
        unreachable!()
    };
    sqlx::query(
        "INSERT INTO control_manual_evidence
            (workspace_id,control_id,control_revision,title,document_reference,document_digest,evidence_on,
             submitted_by_member_id,request_id)
         VALUES ($1,$2,1,'Synthetic record','synthetic-record',$3,$4,'operator','evidence')",
    )
    .bind(&workspace)
    .bind(evidenced.parse::<i64>().unwrap())
    .bind(format!("sha256:{}", "b".repeat(64)))
    .bind(today)
    .execute(&pool)
    .await
    .unwrap();

    let (status, page) = call(&app, CONTROLS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(state_of(&page, overdue), (true, false));
    assert_eq!(state_of(&page, due_today), (false, false));
    assert_eq!(state_of(&page, later), (false, false));
    assert_eq!(state_of(&page, evidenced), (false, true));

    let mut revision = create("evidenced", today.checked_add_days(Days::new(30)).unwrap());
    revision["requestId"] = json!("evidenced-revision");
    revision["expectedRevision"] = json!(1);
    let (status, saved) = call(
        &app,
        &format!("{CONTROLS}/{evidenced}/revisions"),
        Some(&operator),
        Some(revision),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    assert_eq!(saved["control"]["hasEvidence"], false);
    let (_, page) = call(&app, CONTROLS, Some(&operator), None).await;
    assert_eq!(state_of(&page, evidenced), (false, false));

    let (status, foreign_page) = call(&app, CONTROLS, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK, "{foreign_page}");
    assert!(foreign_page["controls"].as_array().unwrap().is_empty());
}
