use super::*;

fn question_ids(body: &Value) -> Vec<&str> {
    body["questions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|question| question["id"].as_str().unwrap())
        .collect()
}

fn questions_path(vendor: &Value) -> String {
    format!(
        "{VENDORS}/{}/review-questions",
        vendor["id"].as_str().unwrap()
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questions_match_vendor_tier_and_data_shared() {
    let fx = fixture(None).await;

    let low = fx.create("low", "Office plants", "none", "none").await;
    let low = fx.tier(&low, "no", "no").await;
    let (status, body) = call(&fx.app, &questions_path(&low), Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["vendorId"], low["id"]);
    assert_eq!(body["tier"], "low");
    assert_eq!(body["dataShared"], "none");
    assert_eq!(body["reviewMustExamineOneOf"], json!([]));
    assert!(
        body["sourceNote"]
            .as_str()
            .unwrap()
            .contains("UK NCSC OGL v3.0")
    );
    assert!(body["sourceNote"].as_str().unwrap().contains("ENISA"));
    let low_ids = question_ids(&body);
    assert_eq!(low_ids.len(), 12);
    assert_eq!(body["domains"].as_array().unwrap().len(), 8);
    assert!(low_ids.contains(&"VRQ-AI-01"));
    assert!(low_ids.contains(&"VRQ-SUB-02"));

    // Medium vendor with both system access and service dependency gets all 52 Medium questions.
    let medium_full = fx.create("med-full", "CI runner", "internal", "none").await;
    let medium_full = fx.tier(&medium_full, "yes", "yes").await;
    let (status, body) = call(
        &fx.app,
        &questions_path(&medium_full),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tier"], "medium");
    assert_eq!(body["dataShared"], "internal");
    assert_eq!(
        body["reviewMustExamineOneOf"],
        json!(["report", "questionnaire", "certificate"])
    );
    let med_full_ids = question_ids(&body);
    assert_eq!(med_full_ids.len(), 52);
    assert!(med_full_ids.contains(&"VRQ-IAM-07"));
    assert!(med_full_ids.contains(&"VRQ-BCR-04"));

    // Medium vendor without system access or service dependency resolves those tierAnswers false.
    let medium_plain = fx
        .create("med-plain", "Ticketing", "internal", "none")
        .await;
    let medium_plain = fx.tier(&medium_plain, "no", "no").await;
    let (status, body) = call(
        &fx.app,
        &questions_path(&medium_plain),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let med_plain_ids = question_ids(&body);
    assert_eq!(med_plain_ids.len(), 50);
    assert!(!med_plain_ids.contains(&"VRQ-IAM-07"));
    assert!(!med_plain_ids.contains(&"VRQ-BCR-04"));

    // High vendor with special-category data and both tier answers gets all 78 questions, and
    // tiering.json keeps the High-tier rule requiring a report or certificate.
    let high_special = fx
        .create(
            "high-special",
            "Health claims",
            "special_category",
            "processor",
        )
        .await;
    let high_special = fx.tier(&high_special, "yes", "yes").await;
    let (status, body) = call(
        &fx.app,
        &questions_path(&high_special),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tier"], "high");
    assert_eq!(body["dataShared"], "special_category");
    assert_eq!(
        body["reviewMustExamineOneOf"],
        json!(["report", "certificate"])
    );
    let high_special_ids = question_ids(&body);
    assert_eq!(high_special_ids.len(), 78);
    assert!(high_special_ids.contains(&"VRQ-AI-08"));

    // High vendor with personal data and neither system access nor service dependency drops the
    // special-category question and the 5 tierAnswers questions.
    let high_personal = fx
        .create("high-personal", "Payroll", "personal", "processor")
        .await;
    let high_personal = fx.tier(&high_personal, "no", "no").await;
    let (status, body) = call(
        &fx.app,
        &questions_path(&high_personal),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let high_personal_ids = question_ids(&body);
    assert_eq!(high_personal_ids.len(), 72);
    assert!(!high_personal_ids.contains(&"VRQ-AI-08"));
    assert!(!high_personal_ids.contains(&"VRQ-IAM-07"));
    assert!(!high_personal_ids.contains(&"VRQ-IAM-08"));
    assert!(!high_personal_ids.contains(&"VRQ-BCR-04"));
    assert!(!high_personal_ids.contains(&"VRQ-BCR-05"));
    assert!(!high_personal_ids.contains(&"VRQ-BCR-06"));
    assert!(high_personal_ids.contains(&"VRQ-LOG-08"));
    assert!(high_personal_ids.contains(&"VRQ-PRI-02"));
    assert!(high_personal_ids.contains(&"VRQ-PRI-09"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questions_resolve_earlier_answers_and_gate_ai_on_vrq_ai_01() {
    let fx = fixture(None).await;

    let low = fx.create("low", "Office plants", "none", "none").await;
    let low = fx.tier(&low, "no", "no").await;
    let base_low = questions_path(&low);

    let (status, body) = call(
        &fx.app,
        &format!("{base_low}?answers=VRQ-SUB-01:no"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids = question_ids(&body);
    assert_eq!(ids.len(), 11);
    assert!(ids.contains(&"VRQ-SUB-01"));
    assert!(!ids.contains(&"VRQ-SUB-02"));

    let (status, body) = call(
        &fx.app,
        &format!("{base_low}?answers=VRQ-SUB-01:yes"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(question_ids(&body).len(), 12);

    // VRQ-AI-01 stays the AI gate with no extra vendor field.
    let medium = fx.create("medium", "Analytics", "internal", "none").await;
    let medium = fx.tier(&medium, "yes", "yes").await;
    let base_med = questions_path(&medium);

    let (status, body) = call(
        &fx.app,
        &format!("{base_med}?answers=VRQ-AI-01:no"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids = question_ids(&body);
    assert_eq!(ids.len(), 48);
    assert!(ids.contains(&"VRQ-AI-01"));
    for follow_up in ["VRQ-AI-02", "VRQ-AI-03", "VRQ-AI-04", "VRQ-AI-05"] {
        assert!(!ids.contains(&follow_up), "{follow_up}");
    }

    let (status, body) = call(
        &fx.app,
        &format!("{base_med}?answers=VRQ-AI-01:yes"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(question_ids(&body).len(), 52);

    let high = fx.create("high", "Payroll", "personal", "processor").await;
    let high = fx.tier(&high, "no", "no").await;
    let base_high = questions_path(&high);
    let (status, body) = call(
        &fx.app,
        &format!("{base_high}?answers=VRQ-AI-01:no,VRQ-SUB-01:no,VRQ-PRI-09:no"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(question_ids(&body).len(), 60);

    // Malformed, unknown, duplicate or invalid answer values are refused with 400.
    for query in [
        "answers=not-a-pair",
        "answers=VRQ-UNKNOWN-99:yes",
        "answers=VRQ-AI-01:maybe",
        "answers=VRQ-AI-01:yes,VRQ-AI-01:no",
    ] {
        let (status, _) = call(
            &fx.app,
            &format!("{base_med}?{query}"),
            Some(&fx.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn untiered_vendor_is_refused_for_review_questions() {
    let fx = fixture(None).await;
    let untiered = fx.create("courier", "Courier", "none", "none").await;
    let (status, body) = call(
        &fx.app,
        &questions_path(&untiered),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::CONFLICT, json!("tier_required"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questions_enforce_workspace_isolation_and_operator_role() {
    let fx = fixture(None).await;
    let vendor = fx
        .create("payments", "Payments processor", "personal", "processor")
        .await;
    let vendor = fx.tier(&vendor, "yes", "no").await;
    let path = questions_path(&vendor);

    // Another workspace's vendor answers 404 with the same body as a missing vendor.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let (missing_status, missing_body) = call(
        &fx.app,
        &format!("{VENDORS}/999999999/review-questions"),
        Some(&fx.operator),
        None,
    )
    .await;
    let (foreign_status, foreign_body) = call(&fx.app, &path, Some(&foreign), None).await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_body, missing_body);

    let (bad_id_status, _) = call(
        &fx.app,
        &format!("{VENDORS}/0/review-questions"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(bad_id_status, StatusCode::BAD_REQUEST);

    // Unauthenticated callers get 401; non-operator roles get 403.
    let (unauth_status, _) = call(&fx.app, &path, None, None).await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

    for (member_id, role) in [
        ("auditor", Role::Reviewer),
        ("tester", Role::Tester),
        ("staff", Role::Participant),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member_id, role).await;
        let (status, body) = call(&fx.app, &path, Some(&cookie), None).await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::FORBIDDEN, json!("role_not_allowed")),
            "{role:?}"
        );
    }
}
