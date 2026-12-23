//! Trust Center branding, questions and answers, and the confidentiality terms on the grant,
//! through the router: an accent and a favicon, the questions the page answers, grants that skip
//! the terms by address or work domain, and the PDF record of an acceptance.

use super::*;

async fn settings(fx: &Fixture, extra: Value) -> (StatusCode, Value) {
    let mut body = json!({
        "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false,
        "expectedUpdatedAt": settings_version(&fx.app, &fx.operator).await
    });
    if let (Some(target), Some(source)) = (body.as_object_mut(), extra.as_object()) {
        target.extend(source.clone());
    }
    call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(body),
    )
    .await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_longest_questions_save_and_a_body_past_the_limit_says_it_is_too_large() {
    use open_compliance_audit::trust_center::{SETTINGS_BODY_LIMIT, branding as limits};
    let fx = fixture().await;
    let faqs: Vec<Value> = (0..limits::FAQ_MAX)
        .map(|index| {
            json!({
                "question": format!("{index} {}", "ü".repeat(limits::FAQ_QUESTION_MAX - 4)),
                "answer": "ü\n".repeat(limits::FAQ_ANSWER_MAX / 2),
            })
        })
        .collect();
    let (status, body) = settings(&fx, json!({ "faqs": faqs })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["settings"]["faqs"].as_array().map(Vec::len),
        Some(limits::FAQ_MAX)
    );

    // A save on settings that changed since they were read is refused and changes nothing.
    for stale in [Value::Null, json!("2020-01-01T00:00:00Z")] {
        let (status, refused) =
            settings(&fx, json!({ "faqs": [], "expectedUpdatedAt": stale })).await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["error"], "revision_changed");
    }
    let (status, unversioned) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false, "faqs": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{unversioned}");
    assert_eq!(unversioned["error"], "expected_updated_at_required");
    assert_eq!(
        settings_version(&fx.app, &fx.operator).await,
        body["settings"]["updatedAt"]
    );

    let (status, body) = settings(&fx, json!({ "summary": "a".repeat(SETTINGS_BODY_LIMIT) })).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["error"], "payload_too_large");
}
