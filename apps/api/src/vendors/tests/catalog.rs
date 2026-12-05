//! Route tests for the shipped starter vendor catalog (`GET /api/vendors/catalog`).

use super::*;

const CATALOG: &str = "/api/vendors/catalog";

const FORBIDDEN_WORKSPACE_KEYS: &[&str] = &[
    "dataShared",
    "processingRole",
    "tierAnswers",
    "computedTier",
    "tier",
    "tieringRationale",
    "registerDefaults",
    "country",
];

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn list_route_returns_every_shipped_vendor_without_workspace_answers() {
    let fx = fixture(None).await;
    let (status, body) = call(&fx.app, CATALOG, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["access"]["memberId"], "priya");
    assert_eq!(body["formatVersion"], 1);
    assert!(
        !body["note"].as_str().unwrap_or_default().is_empty(),
        "{body}"
    );

    let Ok(shipped) = crate::vendors::catalog::shipped() else {
        panic!("the shipped catalog loads");
    };
    assert_eq!(
        body["vendors"],
        json!(shipped.vendors),
        "every shipped vendor, as shipped"
    );
    let vendors = body["vendors"].as_array().expect("vendors array");

    for vendor in vendors {
        let object = vendor.as_object().expect("vendor object");
        let id = object["id"].as_str().expect("vendor id");
        for forbidden in FORBIDDEN_WORKSPACE_KEYS {
            assert!(
                !object.contains_key(*forbidden),
                "vendor {id} must not carry {forbidden}"
            );
        }
        let certifications = object["certifications"]
            .as_array()
            .expect("certifications array");
        for cert in certifications {
            assert_eq!(
                cert["basis"], "stated_by_vendor",
                "certification on {id} must read stated_by_vendor, never verified"
            );
            let source_url = cert["sourceUrl"].as_str().expect("certification sourceUrl");
            assert!(
                source_url.starts_with("https://") || source_url.starts_with("http://"),
                "certification on {id} has invalid sourceUrl: {source_url}"
            );
            assert!(
                cert["dateRead"]
                    .as_str()
                    .is_some_and(|date| !date.is_empty()),
                "certification on {id} must include dateRead"
            );
        }
    }

    let find = |id: &str| {
        vendors
            .iter()
            .find(|vendor| vendor["id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing vendor {id}"))
    };

    // Merged 4 Dec ids and 5 Dec-only additions are present; superseded 5 Dec aliases are absent.
    for present in [
        "amazon-web-services",
        "dbt-labs",
        "docker-hub",
        "elastic",
        "grafana-labs",
        "hcp-terraform",
        "hugging-face",
        "microsoft-defender-for-endpoint",
        "mongodb-atlas",
        "quickbooks",
        "algolia",
        "azure-devops",
        "doppler",
        "webflow",
    ] {
        let _ = find(present);
    }
    for alias in [
        "aws",
        "dbt-cloud",
        "docker",
        "elastic-cloud",
        "grafana-cloud",
        "hashicorp",
        "huggingface",
        "microsoft-defender",
        "mongodb",
        "quickbooks-online",
    ] {
        assert!(
            vendors
                .iter()
                .all(|vendor| vendor["id"].as_str() != Some(alias)),
            "superseded alias {alias} must not appear alongside its 4 Dec id"
        );
    }

    // Multiple legal entities stay as a list; OpenAI and GitHub data fixes hold.
    let openai = find("openai");
    assert!(
        openai["legalEntities"].as_array().unwrap().len() >= 2,
        "openai keeps its multiple legal entities"
    );
    let openai_certs = openai["certifications"].as_array().unwrap();
    assert!(
        openai_certs.iter().all(|cert| !matches!(
            cert["type"].as_str(),
            Some("ISO/IEC 27017" | "ISO/IEC 27018")
        )),
        "openai must not list ISO/IEC 27017 or 27018"
    );
    let openai_pci = openai_certs
        .iter()
        .find(|cert| {
            cert["type"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("PCI DSS"))
        })
        .expect("openai PCI DSS entry");
    assert!(
        openai_pci["scope"]
            .as_str()
            .is_some_and(|scope| scope.contains("delegated payment processing")),
        "openai PCI DSS must carry its delegated payment processing scope"
    );

    let github = find("github");
    let github_iso = github["certifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|cert| {
            cert["type"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("ISO/IEC 27001"))
        })
        .expect("github ISO/IEC 27001 entry");
    assert_eq!(github_iso["type"], "ISO/IEC 27001");
    assert!(
        !github_iso["scope"]
            .as_str()
            .unwrap_or_default()
            .contains("27001:2013"),
        "github ISO/IEC 27001 must not carry the stale 2013 edition"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn catalog_route_refuses_unauthenticated_and_non_operator_roles() {
    let fx = fixture(None).await;
    let (status, _) = call(&fx.app, CATALOG, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for (member, role) in [
        ("auditor", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member, role).await;
        let (status, body) = call(&fx.app, CATALOG, Some(&cookie), None).await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::FORBIDDEN, json!("role_not_allowed")),
            "{role:?}"
        );
    }
}
