use super::*;
use crate::capabilities::Preset;

const FORBIDDEN_INTERNAL_NAMES: &[&str] = &[
    "tiering.json",
    "vendors.rs",
    "reviews.rs",
    "library.json",
    "apps/api/",
    "review_evidence_required",
    "dpa_reference_required",
    "disposition_confirmation",
    "certificate.expiresOn",
    "tierAnswers.",
    "dataShared",
    "dpaReference",
    "dpaSignedOn",
    "formatVersion",
    "special_category",
    "system_access",
    "service_dependency",
    "password_only",
    "unmanaged_or_embedded",
    "retained_indefinitely_or_human_reviewed",
    "'country'",
    "'none'",
    "'personal'",
    "'report'",
    "'certificate'",
    "'yes'",
    "'no'",
    "aicpa-soc2-security",
    "iso-iec-27001",
    "eu-gdpr",
];

fn has_snake_case_identifier(text: &str) -> bool {
    text.as_bytes()
        .windows(3)
        .any(|w| w[1] == b'_' && w[0].is_ascii_alphanumeric() && w[2].is_ascii_alphanumeric())
}

fn has_source_file_extension(text: &str) -> bool {
    text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.' && ch != '-' && ch != '_')
        .map(|token| token.trim_end_matches('.'))
        .any(|token| token.ends_with(".rs") || token.ends_with(".json"))
}

fn assert_plain_reader_text(location: &str, text: &str) {
    for forbidden in FORBIDDEN_INTERNAL_NAMES {
        assert!(
            !text.contains(forbidden),
            "{location} leaks internal name '{forbidden}': {text}"
        );
    }
    assert!(
        !has_snake_case_identifier(text),
        "{location} contains a snake_case identifier: {text}"
    );
    assert!(
        !has_source_file_extension(text),
        "{location} contains a source file reference: {text}"
    );
}

fn assert_no_internal_names(payload: &Value) {
    assert_plain_reader_text("sourceNote", payload["sourceNote"].as_str().unwrap());
    assert_plain_reader_text("licenceNote", payload["licenceNote"].as_str().unwrap());

    let domains = payload["domains"].as_array().unwrap();
    assert_eq!(domains.len(), 10);
    for domain in domains {
        let id = domain["id"].as_str().unwrap();
        assert_plain_reader_text(
            &format!("domain '{id}' title"),
            domain["title"].as_str().unwrap(),
        );
        assert_plain_reader_text(
            &format!("domain '{id}' description"),
            domain["description"].as_str().unwrap(),
        );
    }

    let questions = payload["questions"].as_array().unwrap();
    assert_eq!(questions.len(), 78);
    for question in questions {
        let id = question["id"].as_str().unwrap();
        assert_plain_reader_text(
            &format!("question '{id}' text"),
            question["text"].as_str().unwrap(),
        );
        assert_plain_reader_text(
            &format!("question '{id}' evidenceExpected"),
            question["evidenceExpected"].as_str().unwrap(),
        );
        assert_plain_reader_text(
            &format!("question '{id}' findingTrigger"),
            question["findingTrigger"].as_str().unwrap(),
        );
        if let Some(note) = question["conditionalOn"]["note"].as_str() {
            assert_plain_reader_text(&format!("question '{id}' conditionalOn.note"), note);
        }
        if let Some(options) = question["options"].as_array() {
            for option in options {
                let option_id = option["id"].as_str().unwrap();
                assert_plain_reader_text(
                    &format!("question '{id}' option '{option_id}' label"),
                    option["label"].as_str().unwrap(),
                );
            }
        }
    }
}

#[test]
fn shipped_questions_omit_internal_names_in_reader_text() {
    let shipped: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vendor-review-questions/questions.json"
    )))
    .unwrap();
    assert_no_internal_names(&shipped);
}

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
    assert_no_internal_names(&body);

    // High-tier reviews still require a report or certificate; a questionnaire alone is refused.
    let questionnaire = fx
        .document_version("Completed security questionnaire 2026")
        .await;
    let (status, body) = fx
        .review(
            &high_special,
            "high-questionnaire-only",
            json!({
                "questionnaire": questionnaire,
                "report": null,
                "certificate": null,
            }),
        )
        .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("review_evidence_required"))
    );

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

    // Ended tiered vendors keep review questions readable, while new reviews are refused.
    let ended_low = fx
        .changed(
            &low,
            "offboarding",
            "offboard-low",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Data deleted.",
            }),
        )
        .await;
    assert_eq!(ended_low["status"], "ended");
    let (status, body) = call(
        &fx.app,
        &questions_path(&ended_low),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tier"], "low");
    assert_eq!(body["dataShared"], "none");
    assert_eq!(question_ids(&body), low_ids);

    let (status, body) = fx.review(&ended_low, "review-ended-low", json!({})).await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::CONFLICT, json!("vendor_ended"))
    );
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

    // Among internal presets, only program management (ComplianceManager) may read the
    // questionnaire; presets without program management get 403 role_not_allowed.
    for (member_id, preset, expected) in [
        ("cm-only", Preset::ComplianceManager, StatusCode::OK),
        ("admin-only", Preset::Administrator, StatusCode::FORBIDDEN),
        ("owner-only", Preset::ControlOwner, StatusCode::FORBIDDEN),
        ("contrib-only", Preset::Contributor, StatusCode::FORBIDDEN),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member_id, Role::Operator).await;
        let presets = [preset];
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&fx.workspace)
        .bind(member_id)
        .bind(presets.as_slice())
        .execute(&fx.pool)
        .await
        .unwrap();
        let (status, body) = call(&fx.app, &path, Some(&cookie), None).await;
        assert_eq!(status, expected, "{preset:?}: {body}");
        if expected == StatusCode::FORBIDDEN {
            assert_eq!(body["error"], json!("role_not_allowed"), "{preset:?}");
        }
    }
}

fn draft_path(vendor: &Value) -> String {
    format!("{}/draft", questions_path(vendor))
}

pub(super) async fn call_method(
    app: &Router,
    method: axum::http::Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method.clone()).uri(path);
    if method != axum::http::Method::GET {
        request = request.header(header::ORIGIN, ORIGIN);
    }
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questionnaire_draft_survives_reads_updates_clears_on_review_and_validates_answers()
{
    let fx = fixture(None).await;
    let vendor = fx
        .create("northwind", "Analytics warehouse", "personal", "processor")
        .await;
    let untiered_path = draft_path(&vendor);

    // Untiered vendor returns draft: null on GET, and 409 tier_required on PUT.
    let (status, body) = call(&fx.app, &untiered_path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["draft"], Value::Null);
    let (status, body) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &untiered_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
        })),
    )
    .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::CONFLICT, json!("tier_required"))
    );

    let vendor = fx.tier(&vendor, "no", "no").await;
    let path = draft_path(&vendor);
    let questionnaire_doc = fx
        .document_version("Returned vendor questionnaire 2026")
        .await;
    let report_doc = fx.document_version("Vendor SOC 2 report 2026").await;

    // Save scalar, multi-choice, date, excluded finding rule, and attached document.
    let (status, saved) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": {
                "VRQ-GOV-01": "  Jane Doe (security@vendor.example)  ",
                "VRQ-GOV-02": ["soc2_type2", "iso_27001", "soc2_type2"],
                "VRQ-GOV-04": "2027-06-30",
                "VRQ-GOV-05": "no",
                "VRQ-IAM-01": "password_only",
                "VRQ-AI-01": "no",
            },
            "excludedRuleIds": ["VRQ-IAM-01", "VRQ-IAM-01"],
            "questionnaire": questionnaire_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["vendorId"], vendor["id"]);
    assert_eq!(
        saved["draft"]["answers"]["VRQ-GOV-01"],
        json!("Jane Doe (security@vendor.example)")
    );
    assert_eq!(
        saved["draft"]["answers"]["VRQ-GOV-02"],
        json!(["soc2_type2", "iso_27001"])
    );
    assert_eq!(saved["draft"]["answers"]["VRQ-GOV-04"], json!("2027-06-30"));
    assert_eq!(saved["draft"]["answers"]["VRQ-GOV-05"], json!("no"));
    assert_eq!(saved["draft"]["excludedRuleIds"], json!(["VRQ-IAM-01"]));
    assert_eq!(
        saved["draft"]["questionnaire"]["documentId"],
        questionnaire_doc["documentId"]
    );
    assert_eq!(
        saved["draft"]["questionnaire"]["version"],
        questionnaire_doc["version"]
    );
    assert_eq!(
        saved["draft"]["updatedBy"]["displayName"],
        json!("Priya Shah")
    );

    // A fresh GET (reload / leave and come back) returns the exact saved draft.
    let (status, reloaded) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{reloaded}");
    assert_eq!(reloaded["draft"]["answers"], saved["draft"]["answers"]);
    assert_eq!(
        reloaded["draft"]["excludedRuleIds"],
        saved["draft"]["excludedRuleIds"]
    );
    assert_eq!(
        reloaded["draft"]["questionnaire"],
        saved["draft"]["questionnaire"]
    );

    // Validation rejects unknown question IDs, wrong value shapes, invalid options, and bad dates.
    for invalid_payload in [
        json!({ "workspaceId": fx.workspace, "memberId": "priya", "answers": { "VRQ-UNKNOWN-99": "yes" } }),
        json!({ "workspaceId": fx.workspace, "memberId": "priya", "answers": { "VRQ-GOV-05": "maybe" } }),
        json!({ "workspaceId": fx.workspace, "memberId": "priya", "answers": { "VRQ-GOV-05": ["yes"] } }),
        json!({ "workspaceId": fx.workspace, "memberId": "priya", "answers": { "VRQ-GOV-02": "soc2_type2" } }),
        json!({ "workspaceId": fx.workspace, "memberId": "priya", "answers": { "VRQ-GOV-02": ["unknown_cert"] } }),
        json!({ "workspaceId": fx.workspace, "memberId": "priya", "answers": { "VRQ-GOV-04": "not-a-date" } }),
        json!({ "workspaceId": fx.workspace, "memberId": "priya", "excludedRuleIds": ["VRQ-UNKNOWN-99"] }),
    ] {
        let (status, body) = call_method(
            &fx.app,
            axum::http::Method::PUT,
            &path,
            Some(&fx.operator),
            Some(invalid_payload.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid_payload}: {body}");
    }

    // Session binding mismatch returns 403; mismatched workspaceId in body returns 404.
    let (status, body) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({ "workspaceId": fx.workspace, "memberId": "someone-else", "answers": {} })),
    )
    .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::FORBIDDEN, json!("session_binding_mismatch"))
    );
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({ "workspaceId": "other-ws", "memberId": "priya", "answers": {} })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Saving an empty draft deletes the row and returns draft: null.
    let (status, cleared) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-01": "   " },
            "excludedRuleIds": [],
            "questionnaire": null,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["draft"], Value::Null);

    // Save again, then verify DELETE clears it.
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, deleted) = call_method(
        &fx.app,
        axum::http::Method::DELETE,
        &path,
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["draft"], Value::Null);

    // Save again, then record a review: the server clears the draft atomically.
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
            "questionnaire": questionnaire_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, review_resp) = fx
        .review(
            &vendor,
            "review-clears-draft",
            json!({
                "report": report_doc,
                "questionnaire": questionnaire_doc,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{review_resp}");
    let (status, after_review) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{after_review}");
    assert_eq!(after_review["draft"], Value::Null);

    // Offboarded vendor refuses PUT and DELETE with 409 vendor_ended.
    let ended = fx
        .changed(
            &review_resp["vendor"],
            "offboarding",
            "offboard-draft-vendor",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Confirmed deleted.",
            }),
        )
        .await;
    let (status, body) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &draft_path(&ended),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
        })),
    )
    .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::CONFLICT, json!("vendor_ended"))
    );
    let (status, body) = call_method(
        &fx.app,
        axum::http::Method::DELETE,
        &draft_path(&ended),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::CONFLICT, json!("vendor_ended"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questionnaire_draft_enforces_workspace_isolation_and_operator_role() {
    let fx = fixture(None).await;
    let vendor = fx
        .create("payments", "Payments processor", "personal", "processor")
        .await;
    let vendor = fx.tier(&vendor, "yes", "no").await;
    let path = draft_path(&vendor);

    // Save a draft in the owning workspace first.
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Another workspace's operator gets a byte-identical 404 on GET, PUT, and DELETE.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let missing_path = format!("{VENDORS}/999999999/review-questions/draft");

    let (missing_get_status, missing_get_body) =
        call(&fx.app, &missing_path, Some(&fx.operator), None).await;
    let (foreign_get_status, foreign_get_body) = call(&fx.app, &path, Some(&foreign), None).await;
    assert_eq!(missing_get_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_get_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_get_body, missing_get_body);

    let (missing_put_status, missing_put_body) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &missing_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "yes" },
        })),
    )
    .await;
    let (foreign_put_status, foreign_put_body) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "yes" },
        })),
    )
    .await;
    assert_eq!(missing_put_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_put_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_put_body, missing_put_body);

    let (missing_del_status, missing_del_body) = call_method(
        &fx.app,
        axum::http::Method::DELETE,
        &missing_path,
        Some(&fx.operator),
        None,
    )
    .await;
    let (foreign_del_status, foreign_del_body) = call_method(
        &fx.app,
        axum::http::Method::DELETE,
        &path,
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(missing_del_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_del_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_del_body, missing_del_body);

    // Owning workspace's draft stays untouched after foreign workspace attempts.
    let (status, still_there) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{still_there}");
    assert_eq!(still_there["draft"]["answers"]["VRQ-GOV-05"], json!("no"));

    // Foreign workspace cannot attach the owning workspace's document version to its own vendor.
    let own_doc = fx.document_version("Owning workspace questionnaire").await;
    let (status, foreign_vendor) = call(
        &fx.app,
        VENDORS,
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "priya",
            "requestId": "foreign-vendor-1",
            "name": "Foreign vendor",
            "service": "Hosted service",
            "ownerMemberId": "priya",
            "dataShared": "internal",
            "processingRole": "none",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_vendor}");
    let foreign_id = foreign_vendor["vendor"]["id"].as_str().unwrap();
    let (status, _) = call(
        &fx.app,
        &format!("{VENDORS}/{foreign_id}/tier"),
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "priya",
            "requestId": "foreign-vendor-tier",
            "expectedRevision": 1,
            "answers": { "system_access": "no", "service_dependency": "no" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &format!("{VENDORS}/{foreign_id}/review-questions/draft"),
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "priya",
            "answers": {},
            "questionnaire": own_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Tombstoned document versions are refused with 409 evidence_tombstoned on PUT, and a
    // previously attached version tombstoned later is omitted from GET while preserving answers.
    let tomb_doc = fx.document_version("Tombstoned questionnaire").await;
    let tomb_doc_id: i64 = tomb_doc["documentId"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET tombstoned_at = statement_timestamp()
         WHERE (workspace_id, document_id, version) = ($1, $2, 1)",
    )
    .bind(&fx.workspace)
    .bind(tomb_doc_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, tomb_resp) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
            "questionnaire": tomb_doc,
        })),
    )
    .await;
    assert_eq!(
        (status, tomb_resp["error"].clone()),
        (StatusCode::CONFLICT, json!("evidence_tombstoned"))
    );

    let later_tomb_doc = fx
        .document_version("Questionnaire tombstoned after draft save")
        .await;
    let later_tomb_id: i64 = later_tomb_doc["documentId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (status, saved_with_doc) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
            "questionnaire": later_tomb_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_with_doc}");
    assert_eq!(
        saved_with_doc["draft"]["questionnaire"]["documentId"],
        later_tomb_doc["documentId"]
    );
    sqlx::query(
        "UPDATE evidence_document_versions
         SET tombstoned_at = statement_timestamp()
         WHERE (workspace_id, document_id, version) = ($1, $2, 1)",
    )
    .bind(&fx.workspace)
    .bind(later_tomb_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, after_tomb) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{after_tomb}");
    assert_eq!(after_tomb["draft"]["questionnaire"], Value::Null);
    assert_eq!(after_tomb["draft"]["answers"]["VRQ-GOV-05"], json!("no"));

    // Unauthenticated callers get 401; non-operator roles and non-program-management presets get 403.
    for method in [
        axum::http::Method::GET,
        axum::http::Method::PUT,
        axum::http::Method::DELETE,
    ] {
        let (status, _) = call_method(&fx.app, method.clone(), &path, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
    }
    for (member_id, role) in [
        ("draft-auditor", Role::Reviewer),
        ("draft-tester", Role::Tester),
        ("draft-staff", Role::Participant),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member_id, role).await;
        for method in [
            axum::http::Method::GET,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
        ] {
            let body = (method == axum::http::Method::PUT).then(
                || json!({ "workspaceId": fx.workspace, "memberId": member_id, "answers": {} }),
            );
            let (status, resp) =
                call_method(&fx.app, method.clone(), &path, Some(&cookie), body).await;
            assert_eq!(
                (status, resp["error"].clone()),
                (StatusCode::FORBIDDEN, json!("role_not_allowed")),
                "{role:?} {method}"
            );
        }
    }

    // Among operator presets, only ComplianceManager (program management) is admitted across
    // GET, PUT, and DELETE; Administrator, ControlOwner, Contributor, and Approver get 403.
    for (member_id, preset, expected) in [
        ("draft-cm-only", Preset::ComplianceManager, StatusCode::OK),
        (
            "draft-admin-only",
            Preset::Administrator,
            StatusCode::FORBIDDEN,
        ),
        (
            "draft-owner-only",
            Preset::ControlOwner,
            StatusCode::FORBIDDEN,
        ),
        (
            "draft-contrib-only",
            Preset::Contributor,
            StatusCode::FORBIDDEN,
        ),
        (
            "draft-approver-only",
            Preset::Approver,
            StatusCode::FORBIDDEN,
        ),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member_id, Role::Operator).await;
        let presets = [preset];
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&fx.workspace)
        .bind(member_id)
        .bind(presets.as_slice())
        .execute(&fx.pool)
        .await
        .unwrap();
        for method in [
            axum::http::Method::PUT,
            axum::http::Method::GET,
            axum::http::Method::DELETE,
        ] {
            let body = (method == axum::http::Method::PUT).then(|| {
                json!({
                    "workspaceId": fx.workspace,
                    "memberId": member_id,
                    "answers": { "VRQ-GOV-05": "yes" },
                })
            });
            let (status, resp) =
                call_method(&fx.app, method.clone(), &path, Some(&cookie), body).await;
            assert_eq!(status, expected, "{preset:?} {method}: {resp}");
            if expected == StatusCode::FORBIDDEN {
                assert_eq!(
                    resp["error"],
                    json!("role_not_allowed"),
                    "{preset:?} {method}"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questionnaire_draft_isolates_members_in_same_workspace_and_survives_sign_out() {
    let fx = fixture(None).await;
    let vendor = fx
        .create("ledger-iso", "Payroll processing", "personal", "processor")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let path = draft_path(&vendor);

    // Two ComplianceManager operators in the same workspace.
    let priya_presets = [Preset::ComplianceManager];
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&fx.workspace)
    .bind("priya")
    .bind(priya_presets.as_slice())
    .execute(&fx.pool)
    .await
    .unwrap();

    let alex = sign_in(&fx.pool, &fx.app, &fx.workspace, "alex", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&fx.workspace)
    .bind("alex")
    .bind(priya_presets.as_slice())
    .execute(&fx.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name) VALUES ($1,'alex','Alex Chen')",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();

    let priya_doc = fx.document_version("Priya returned questionnaire").await;
    let alex_doc = fx.document_version("Alex returned questionnaire").await;
    let report_doc = fx.document_version("Shared SOC 2 report").await;

    // Priya saves a draft; Alex in the same workspace never reads it.
    let (status, priya_saved) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": {
                "VRQ-GOV-01": "Priya security contact",
                "VRQ-GOV-05": "no",
            },
            "excludedRuleIds": ["VRQ-GOV-05"],
            "questionnaire": priya_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{priya_saved}");

    let (status, alex_before) = call(&fx.app, &path, Some(&alex), None).await;
    assert_eq!(status, StatusCode::OK, "{alex_before}");
    assert_eq!(alex_before["draft"], Value::Null);

    // Alex saves their own draft; Priya's draft is never overwritten.
    let (status, alex_saved) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&alex),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "alex",
            "answers": {
                "VRQ-GOV-01": "Alex security contact",
                "VRQ-GOV-05": "yes",
            },
            "excludedRuleIds": ["VRQ-IAM-01"],
            "questionnaire": alex_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alex_saved}");
    assert_eq!(
        alex_saved["draft"]["updatedBy"]["displayName"],
        json!("Alex Chen")
    );

    let (status, priya_read) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_read}");
    assert_eq!(
        priya_read["draft"]["answers"]["VRQ-GOV-01"],
        json!("Priya security contact")
    );
    assert_eq!(priya_read["draft"]["answers"]["VRQ-GOV-05"], json!("no"));
    assert_eq!(
        priya_read["draft"]["excludedRuleIds"],
        json!(["VRQ-GOV-05"])
    );
    assert_eq!(
        priya_read["draft"]["questionnaire"]["documentId"],
        priya_doc["documentId"]
    );

    // Alex clearing their own draft never deletes Priya's draft.
    let (status, alex_deleted) = call_method(
        &fx.app,
        axum::http::Method::DELETE,
        &path,
        Some(&alex),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alex_deleted}");
    assert_eq!(alex_deleted["draft"], Value::Null);

    let (status, priya_after_alex_delete) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_after_alex_delete}");
    assert_eq!(
        priya_after_alex_delete["draft"]["answers"]["VRQ-GOV-01"],
        json!("Priya security contact")
    );
    assert_eq!(
        priya_after_alex_delete["draft"]["questionnaire"]["documentId"],
        priya_doc["documentId"]
    );

    // Alex saves a fresh draft, then Priya records a review: Priya's own draft clears atomically
    // while Alex's independent draft remains intact.
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&alex),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "alex",
            "answers": {
                "VRQ-GOV-01": "Alex kept across review",
                "VRQ-GOV-05": "no",
            },
            "questionnaire": alex_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, review_resp) = fx
        .review(
            &vendor,
            "priya-review-clears-only-priya-draft",
            json!({
                "report": report_doc,
                "questionnaire": priya_doc,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{review_resp}");

    let (status, priya_after_review) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_after_review}");
    assert_eq!(priya_after_review["draft"], Value::Null);

    let (status, alex_after_priya_review) = call(&fx.app, &path, Some(&alex), None).await;
    assert_eq!(status, StatusCode::OK, "{alex_after_priya_review}");
    assert_eq!(
        alex_after_priya_review["draft"]["answers"]["VRQ-GOV-01"],
        json!("Alex kept across review")
    );
    assert_eq!(
        alex_after_priya_review["draft"]["questionnaire"]["documentId"],
        alex_doc["documentId"]
    );

    // Alex's draft survives sign-out and a fresh sign-in.
    let sign_out_response = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(axum::http::Method::DELETE)
                .uri("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &alex)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sign_out_response.status(), StatusCode::NO_CONTENT);

    let (status, _) = call(&fx.app, &path, Some(&alex), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let alex_reauthenticated =
        sign_in(&fx.pool, &fx.app, &fx.workspace, "alex", Role::Operator).await;
    let (status, alex_after_sign_in) =
        call(&fx.app, &path, Some(&alex_reauthenticated), None).await;
    assert_eq!(status, StatusCode::OK, "{alex_after_sign_in}");
    assert_eq!(
        alex_after_sign_in["draft"]["answers"]["VRQ-GOV-01"],
        json!("Alex kept across review")
    );
    assert_eq!(
        alex_after_sign_in["draft"]["answers"]["VRQ-GOV-05"],
        json!("no")
    );
    assert_eq!(
        alex_after_sign_in["draft"]["questionnaire"]["documentId"],
        alex_doc["documentId"]
    );
}
