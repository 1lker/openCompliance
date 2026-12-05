use std::collections::HashSet;

use super::*;

const POLICIES: &str = "/api/program/policies";
const TEMPLATES: &str = "/api/program/policies/templates";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_templates_route_serves_plain_text_templates_and_creates_matching_drafts() {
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

    let (status, _) = call(&app, TEMPLATES, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(call(&app, TEMPLATES, Some(cookie), None).await, wrong_role);
    }

    let (status, catalog) = call(&app, TEMPLATES, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    assert_eq!(catalog["access"]["workspaceId"], workspace);
    assert!(
        catalog["sourceNote"]
            .as_str()
            .is_some_and(|note| !note.is_empty())
    );
    assert!(
        catalog["licenceNote"]
            .as_str()
            .is_some_and(|note| !note.is_empty())
    );

    let templates = catalog["templates"].as_array().unwrap();
    assert_eq!(templates.len(), 29);

    let returned_ids: HashSet<&str> = templates
        .iter()
        .map(|template| template["id"].as_str().unwrap())
        .collect();
    let required_slugs = [
        "acceptable-use-policy",
        "access-control-policy",
        "backup-policy",
        "business-continuity-policy",
        "change-management-policy",
        "data-protection-policy",
        "incident-response-policy",
        "information-security-policy",
        "logging-and-monitoring-policy",
        "risk-management-policy",
        "supplier-security-policy",
    ];
    for slug in required_slugs {
        assert!(
            returned_ids.contains(slug),
            "missing shipped required policy slug: {slug}"
        );
    }
    let primary_controls: HashSet<&str> = templates
        .iter()
        .filter_map(|template| template["shippedPrimaryStarterControl"].as_str())
        .collect();
    let pack_required_controls: HashSet<&str> = [
        ("aicpa-soc2-security", "2017"),
        ("iso-iec-27001", "2022"),
        ("eu-gdpr", "2016-679"),
    ]
    .into_iter()
    .flat_map(|(framework, edition)| {
        crate::framework_packs::catalogue::required_policies(framework, edition)
    })
    .map(|item| item.starter_control.as_str())
    .collect();
    assert_eq!(primary_controls, pack_required_controls);

    for template in templates {
        let id = template["id"].as_str().unwrap();
        let title = template["title"].as_str().unwrap();
        let content = template["content"].as_str().unwrap();
        assert!(
            !content
                .lines()
                .any(|line| line.trim_start().starts_with('#')),
            "{id}: shipped template still contains a Markdown heading line"
        );
        assert!(
            !content.contains("**"),
            "{id}: shipped template still contains bold markers"
        );
        let placeholders = template["placeholders"].as_array().unwrap();
        assert!(!placeholders.is_empty(), "{id}: expected placeholders");
        for placeholder in placeholders {
            let token = placeholder.as_str().unwrap();
            assert!(
                content.contains(token),
                "{id}: placeholder {token} not found in content"
            );
        }

        let create = json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": format!("from-{id}"),
            "title": title,
            "content": content,
        });
        let (created_status, created) = call(&app, POLICIES, Some(&operator), Some(create)).await;
        assert_eq!(created_status, StatusCode::CREATED, "{id}: {created}");
        assert_eq!(created["revision"]["title"], title);
        assert_eq!(created["revision"]["content"], content);
        assert_eq!(created["revision"]["state"], "draft");

        let policy_id = created["revision"]["policyId"].as_str().unwrap();
        let (detail_status, detail) = call(
            &app,
            &format!("{POLICIES}/{policy_id}"),
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(detail_status, StatusCode::OK, "{id}: {detail}");
        assert_eq!(detail["currentRevision"]["content"], content);
    }

    let password_template = templates
        .iter()
        .find(|template| template["id"] == "authentication-and-password-policy")
        .unwrap();
    let password_content = password_template["content"].as_str().unwrap();
    assert!(password_content.contains("NIST SP 800-63B-4"));
    assert!(password_content.contains("at least 15 characters"));
    assert!(password_content.contains("at least 8 characters"));
    assert!(password_content.contains("allow a maximum of at least 64 characters"));
    assert!(password_content.contains("not a cap"));
}
