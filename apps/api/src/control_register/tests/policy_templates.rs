use std::collections::HashSet;

use super::*;

const POLICIES: &str = "/api/program/policies";
const TEMPLATES: &str = "/api/program/policies/templates";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_templates_route_serves_plain_text_templates_and_creates_matching_drafts() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let shipped_packs = [
        ("aicpa-soc2-security", "2017"),
        ("aicpa-soc2-availability", "2017"),
        ("aicpa-soc2-confidentiality", "2017"),
        ("aicpa-soc2-processing-integrity", "2017"),
        ("aicpa-soc2-privacy", "2017"),
        ("iso-iec-27001", "2022"),
        ("eu-gdpr", "2016-679"),
        ("tr-kvkk", "6698-2024"),
        ("tr-big-rehberi", "1.1-2026-03"),
        ("au-essential-eight", "2023-11-ism-2026.09.4"),
        ("eu-nis2", "2022-2555-2024-2690"),
        ("eu-dora", "2022-2554-l2-2024-2025"),
        ("eu-ai-act", "2024-1689-2026-07-27"),
        ("eu-cra", "2024-2847"),
        ("uk-gdpr", "2016-679-uk-2026-09-30"),
        ("uk-cyber-essentials", "v3.3"),
        ("nist-csf", "2.0"),
        ("nist-sp-800-53", "r5-5.2.0"),
        ("nist-sp-800-171", "r3"),
        ("cmmc", "2.0-32cfr170"),
        ("fedramp", "cr26-v33"),
        ("nist-ai-rmf", "1.0"),
        ("hipaa-security-rule", "45cfr164c-2020"),
        ("ccpa-cpra", "2026"),
        ("nydfs-500", "23nycrr500-2023"),
        ("ftc-safeguards", "16cfr314-2024"),
        ("pci-dss", "4.0.1"),
    ];
    let listed = || {
        shipped_packs.into_iter().flat_map(|(framework, edition)| {
            crate::framework_packs::catalogue::required_policies(framework, edition)
        })
    };
    // Every policy a shipped pack lists is served, flagged as a shipped required policy, and no
    // other template carries the flag.
    let required_slugs: HashSet<&str> = listed().map(|item| item.policy.as_str()).collect();
    assert_eq!(required_slugs.len(), 15);
    let flagged: HashSet<&str> = templates
        .iter()
        .filter(|template| template["inShippedRequiredPolicies"] == true)
        .map(|template| template["id"].as_str().unwrap())
        .collect();
    assert_eq!(flagged, required_slugs);
    assert!(required_slugs.is_subset(&returned_ids));
    let primary_controls: HashSet<&str> = templates
        .iter()
        .filter_map(|template| template["shippedPrimaryStarterControl"].as_str())
        .collect();
    let pack_required_controls: HashSet<&str> =
        listed().map(|item| item.starter_control.as_str()).collect();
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

        assert_eq!(
            template["version"], 1,
            "{id}: every template starts at version 1"
        );
        let guidance = template["guidance"].as_array().unwrap();
        assert!(!guidance.is_empty(), "{id}: expected guidance notes");
        for note in guidance {
            assert!(
                !content.contains(note.as_str().unwrap()),
                "{id}: a guidance note is part of the policy text"
            );
        }

        let create = json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": format!("from-{id}"),
            "title": title,
            "content": content,
            "template": {"id": id, "version": 1},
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
        assert_eq!(
            detail["policy"]["template"],
            json!({"id": id, "version": 1, "title": title, "latestVersion": 1}),
            "{id}: the policy names the template version it was started from"
        );
    }

    // A retry with the same request ID but another template is a different request.
    let first = &templates[0];
    let retry = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": format!("from-{}", first["id"].as_str().unwrap()),
        "title": first["title"],
        "content": first["content"],
        "template": {"id": templates[1]["id"], "version": 1},
    });
    assert_eq!(
        call(&app, POLICIES, Some(&operator), Some(retry)).await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );
    // Only a template this release ships, at the version it ships, can be named.
    for template in [
        json!({"id": "no-such-template", "version": 1}),
        json!({"id": first["id"], "version": 2}),
        json!({"id": first["id"], "version": 0}),
    ] {
        let create = json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "unknown-template",
            "title": "Policy",
            "content": "Text",
            "template": template,
        });
        let (status, body) = call(&app, POLICIES, Some(&operator), Some(create)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{template}: {body}");
    }
    // A policy written from scratch names no template.
    let blank = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "blank-policy",
        "title": "Policy",
        "content": "Text",
    });
    let (status, created) = call(&app, POLICIES, Some(&operator), Some(blank)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let policy_id = created["revision"]["policyId"].as_str().unwrap();
    let (_, detail) = call(
        &app,
        &format!("{POLICIES}/{policy_id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(detail["policy"]["template"], Value::Null);
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/template-comparison"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a policy without a template has nothing to compare"
    );

    // The policy's text beside the template text this release ships: unchanged until edited.
    let (_, list) = call(
        &app,
        &format!("{POLICIES}?q=Access%20Control"),
        Some(&operator),
        None,
    )
    .await;
    let from_template = list["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|policy| policy["template"]["id"] == "access-control-policy")
        .expect("the register lists the template a policy came from");
    assert_eq!(from_template["template"]["latestVersion"], 1);
    let compared_id = from_template["id"].as_str().unwrap();
    let (status, compared) = call(
        &app,
        &format!("{POLICIES}/{compared_id}/template-comparison"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{compared}");
    assert_eq!(compared["template"]["id"], "access-control-policy");
    assert_eq!(compared["revision"]["revision"], 1);
    let changes = compared["changes"].as_array().unwrap();
    assert!(!changes.is_empty());
    assert!(
        changes.iter().all(|change| change["kind"] == "unchanged"),
        "{compared}"
    );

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

/// The template's placeholders in the order they first appear in its text, as a refusal lists them.
fn placeholders_in_order(template: &Value) -> Vec<String> {
    let content = template["content"].as_str().unwrap();
    let mut found: Vec<(usize, String)> = template["placeholders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|placeholder| {
            let placeholder = placeholder.as_str().unwrap();
            (content.find(placeholder).unwrap(), placeholder.to_owned())
        })
        .collect();
    found.sort();
    found
        .into_iter()
        .map(|(_, placeholder)| placeholder)
        .collect()
}

fn fill(content: &str, placeholders: &[String]) -> String {
    placeholders
        .iter()
        .fold(content.to_owned(), |text, placeholder| {
            text.replace(placeholder.as_str(), "Northwind")
        })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_draft_with_template_placeholders_is_saved_but_neither_submitted_nor_approved() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    let (status, catalog) = call(&app, TEMPLATES, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let template = catalog["templates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|template| template["id"] == "incident-response-policy")
        .unwrap();
    let title = template["title"].as_str().unwrap();
    let content = template["content"].as_str().unwrap();
    let listed = placeholders_in_order(template);
    assert!(listed.len() > 1);

    let create = json!({"workspaceId": workspace, "memberId": "operator", "requestId": "from-template",
        "title": title, "content": content});
    let (status, created) = call(&app, POLICIES, Some(&operator), Some(create)).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a draft with placeholders is saved: {created}"
    );
    let id = created["revision"]["policyId"].as_str().unwrap();
    let history = format!("{POLICIES}/{id}/revisions");
    let action = |revision: u32, action: &str| format!("{history}/{revision}/{action}");
    let submission = |request: &str| json!({"workspaceId": workspace, "memberId": "operator", "requestId": request});
    let approval = |request: &str, decision: &str| {
        json!({"workspaceId": workspace, "memberId": "operator",
        "requestId": request, "decision": decision, "reason": "Reviewed.", "singleOperator": decision == "approved"})
    };
    let refused = (
        StatusCode::UNPROCESSABLE_ENTITY,
        json!({"error": "policy_has_placeholders", "placeholders": listed}),
    );

    assert_eq!(
        call(
            &app,
            &action(1, "submit"),
            Some(&operator),
            Some(submission("submit-one"))
        )
        .await,
        refused,
        "submitting names every placeholder left"
    );
    assert_eq!(
        call(
            &app,
            &action(1, "review"),
            Some(&operator),
            Some(approval("approve-one", "approved"))
        )
        .await,
        refused,
        "approving a draft that was never submitted is refused the same way"
    );
    let (_, detail) = call(&app, &format!("{POLICIES}/{id}"), Some(&operator), None).await;
    assert_eq!(detail["currentRevision"]["state"], "draft");
    assert!(detail["currentRevision"]["submission"].is_null());
    assert!(detail["currentRevision"]["review"].is_null());

    let (status, returned) = call(
        &app,
        &action(1, "review"),
        Some(&operator),
        Some(approval("changes-one", "changes_requested")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "only an approval is refused: {returned}"
    );

    let revise = |revision: u32, request: &str, text: String| {
        json!({"workspaceId": workspace, "memberId": "operator",
        "requestId": request, "expectedRevision": revision, "title": title, "content": text, "changeClass": "material"})
    };
    let (almost, rest) = listed.split_at(listed.len() - 1);
    let (status, second) = call(
        &app,
        &history,
        Some(&operator),
        Some(revise(1, "draft-two", fill(content, almost))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(
        call(
            &app,
            &action(2, "submit"),
            Some(&operator),
            Some(submission("submit-two"))
        )
        .await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "policy_has_placeholders", "placeholders": rest})
        ),
        "a placeholder filled is no longer listed"
    );

    let (status, third) = call(
        &app,
        &history,
        Some(&operator),
        Some(revise(2, "draft-three", fill(content, &listed))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{third}");
    let (status, submitted) = call(
        &app,
        &action(3, "submit"),
        Some(&operator),
        Some(submission("submit-three")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    assert_eq!(submitted["revision"]["state"], "in_review");
    let (status, replay) = call(
        &app,
        &action(3, "submit"),
        Some(&operator),
        Some(submission("submit-three")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    let (status, approved) = call(
        &app,
        &action(3, "review"),
        Some(&operator),
        Some(approval("approve-three", "approved")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    assert_eq!(approved["revision"]["state"], "approved");

    let titled = format!("[Organization Name] {title}");
    let create = json!({"workspaceId": workspace, "memberId": "operator", "requestId": "titled-draft",
        "title": titled, "content": fill(content, &listed)});
    let (status, created) = call(&app, POLICIES, Some(&operator), Some(create)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap();
    let history = format!("{POLICIES}/{id}/revisions");
    let action = |revision: u32, action: &str| format!("{history}/{revision}/{action}");
    let in_title = (
        StatusCode::UNPROCESSABLE_ENTITY,
        json!({"error": "policy_has_placeholders", "placeholders": ["[Organization Name]"]}),
    );
    assert_eq!(
        call(
            &app,
            &action(1, "submit"),
            Some(&operator),
            Some(submission("submit-titled"))
        )
        .await,
        in_title,
        "a placeholder left in the title is refused at submit"
    );
    assert_eq!(
        call(
            &app,
            &action(1, "review"),
            Some(&operator),
            Some(approval("approve-titled", "approved"))
        )
        .await,
        in_title,
        "and at approval"
    );
    let retitled = json!({"workspaceId": workspace, "memberId": "operator", "requestId": "titled-two",
        "expectedRevision": 1, "title": title, "content": fill(content, &listed), "changeClass": "material"});
    let (status, second) = call(&app, &history, Some(&operator), Some(retitled)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let (status, submitted) = call(
        &app,
        &action(2, "submit"),
        Some(&operator),
        Some(submission("submit-titled-two")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
}
