use std::borrow::Cow;

use axum::Router;

use super::*;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const MIGRATION_DESCRIPTION: &str = "framework pack own headings";
const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";
const OLD_ISO_DIGEST: &str = "679b9b2cb6a58a03fa9cf6f10f67f8a18d598bcfe6c46849b1b2c827a2d21fc9";
const OLD_SOC2_DIGEST: &str = "bb6dcae493a0b76e7e3c79037ac38bafd32455458607b944632f334b7447f68c";

/// The 48 publisher headings stored in workspaces that activated ISO/IEC 27001 or SOC 2 Security
/// before migration 0137.
const OLD_TITLES: [(&str, &str, &str, &str); 48] = [
    ("iso-iec-27001", "2022", "5", "Leadership"),
    ("iso-iec-27001", "2022", "6", "Planning"),
    ("iso-iec-27001", "2022", "7", "Support"),
    ("iso-iec-27001", "2022", "8", "Operation"),
    ("iso-iec-27001", "2022", "9", "Performance evaluation"),
    ("iso-iec-27001", "2022", "10", "Improvement"),
    ("iso-iec-27001", "2022", "A.5", "Organizational controls"),
    ("iso-iec-27001", "2022", "A.6", "People controls"),
    ("iso-iec-27001", "2022", "A.7", "Physical controls"),
    ("iso-iec-27001", "2022", "A.8", "Technological controls"),
    ("iso-iec-27001", "2022", "A.5.5", "Contact with authorities"),
    ("iso-iec-27001", "2022", "A.5.7", "Threat intelligence"),
    ("iso-iec-27001", "2022", "A.5.11", "Return of assets"),
    ("iso-iec-27001", "2022", "A.5.14", "Information transfer"),
    ("iso-iec-27001", "2022", "A.5.16", "Identity management"),
    ("iso-iec-27001", "2022", "A.5.18", "Access rights"),
    (
        "iso-iec-27001",
        "2022",
        "A.5.37",
        "Documented operating procedures",
    ),
    ("iso-iec-27001", "2022", "A.6.4", "Disciplinary process"),
    ("iso-iec-27001", "2022", "A.6.7", "Remote working"),
    ("iso-iec-27001", "2022", "A.7.2", "Physical entry"),
    ("iso-iec-27001", "2022", "A.7.6", "Working in secure areas"),
    ("iso-iec-27001", "2022", "A.7.10", "Storage media"),
    ("iso-iec-27001", "2022", "A.7.11", "Supporting utilities"),
    ("iso-iec-27001", "2022", "A.7.12", "Cabling security"),
    ("iso-iec-27001", "2022", "A.7.13", "Equipment maintenance"),
    (
        "iso-iec-27001",
        "2022",
        "A.7.14",
        "Secure disposal or reuse of equipment",
    ),
    ("iso-iec-27001", "2022", "A.8.5", "Secure authentication"),
    ("iso-iec-27001", "2022", "A.8.6", "Capacity management"),
    ("iso-iec-27001", "2022", "A.8.9", "Configuration management"),
    ("iso-iec-27001", "2022", "A.8.10", "Information deletion"),
    ("iso-iec-27001", "2022", "A.8.11", "Data masking"),
    ("iso-iec-27001", "2022", "A.8.12", "Data leakage prevention"),
    ("iso-iec-27001", "2022", "A.8.15", "Logging"),
    ("iso-iec-27001", "2022", "A.8.17", "Clock synchronisation"),
    ("iso-iec-27001", "2022", "A.8.20", "Network security"),
    ("iso-iec-27001", "2022", "A.8.23", "Web filtering"),
    (
        "iso-iec-27001",
        "2022",
        "A.8.25",
        "Secure development lifecycle",
    ),
    (
        "iso-iec-27001",
        "2022",
        "A.8.26",
        "Application security requirements",
    ),
    ("iso-iec-27001", "2022", "A.8.28", "Secure coding"),
    ("iso-iec-27001", "2022", "A.8.30", "Outsourced development"),
    ("iso-iec-27001", "2022", "A.8.32", "Change management"),
    ("aicpa-soc2-security", "2017", "CC1", "Control environment"),
    ("aicpa-soc2-security", "2017", "CC3", "Risk assessment"),
    (
        "aicpa-soc2-security",
        "2017",
        "CC4",
        "Monitoring activities",
    ),
    ("aicpa-soc2-security", "2017", "CC5", "Control activities"),
    ("aicpa-soc2-security", "2017", "CC7", "System operations"),
    ("aicpa-soc2-security", "2017", "CC8", "Change management"),
    ("aicpa-soc2-security", "2017", "CC9", "Risk mitigation"),
];

async fn activate(
    app: &Router,
    cookie: &str,
    workspace: &str,
    pack_path: &str,
    request: &str,
    active: bool,
) {
    let (status, body) = call(
        app,
        &format!("{pack_path}/activation"),
        Some(cookie),
        Some(activation(workspace, request, active)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pack_path}: {body}");
}

async fn requirements_titles(app: &Router, cookie: &str, pack_path: &str) -> Vec<(String, String)> {
    let (status, view) = call(
        app,
        &format!("{pack_path}/requirements"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pack_path}: {view}");
    view["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["identifier"].as_str().unwrap().to_owned(),
                item["title"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

async fn stored_digest(
    pool: &PgPool,
    workspace: &str,
    origin: &str,
    framework: &str,
    edition: &str,
) -> String {
    sqlx::query_scalar(
        "SELECT content_digest FROM framework_packs
         WHERE workspace_id = $1 AND origin = $2::framework_pack_origin
           AND framework = $3 AND edition = $4",
    )
    .bind(workspace)
    .bind(origin)
    .bind(framework)
    .bind(edition)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn rewind_shipped_packs(pool: &PgPool, workspace: &str, include_soc2: bool) {
    for (framework, edition, identifier, old_title) in OLD_TITLES {
        if !include_soc2 && framework == "aicpa-soc2-security" {
            continue;
        }
        let updated = sqlx::query(
            "UPDATE framework_pack_requirements r
             SET title = $5
             FROM framework_packs p
             WHERE (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
               AND p.workspace_id = $1 AND p.origin = 'shipped'
               AND p.framework = $2 AND p.edition = $3 AND r.identifier = $4",
        )
        .bind(workspace)
        .bind(framework)
        .bind(edition)
        .bind(identifier)
        .bind(old_title)
        .execute(pool)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(updated, 1, "{workspace} {framework} {identifier}");
    }
    let digests: &[(&str, &str, &str)] = if include_soc2 {
        &[
            ("iso-iec-27001", "2022", OLD_ISO_DIGEST),
            ("aicpa-soc2-security", "2017", OLD_SOC2_DIGEST),
        ]
    } else {
        &[("iso-iec-27001", "2022", OLD_ISO_DIGEST)]
    };
    for &(framework, edition, digest) in digests {
        let updated = sqlx::query(
            "UPDATE framework_packs
             SET content_digest = $4
             WHERE workspace_id = $1 AND origin = 'shipped'
               AND framework = $2 AND edition = $3",
        )
        .bind(workspace)
        .bind(framework)
        .bind(edition)
        .bind(digest)
        .execute(pool)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(updated, 1, "{workspace} {framework}");
    }
}

fn title_of<'a>(titles: &'a [(String, String)], identifier: &str) -> &'a str {
    titles
        .iter()
        .find(|(code, _)| code == identifier)
        .map(|(_, title)| title.as_str())
        .unwrap_or_else(|| panic!("missing identifier {identifier}"))
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn migration_rewrites_the_48_stored_headings_and_digests_idempotently() {
    let base = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    let name: String = format!(
        "pack_headings_migration_{}",
        access::random_token().unwrap().to_lowercase()
    )
    .chars()
    .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
    .take(48)
    .collect();
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&base)
        .await
        .unwrap();
    let pool = PgPool::connect_with(base.connect_options().as_ref().clone().database(&name))
        .await
        .unwrap();
    let full = &open_compliance_migrations::MIGRATOR;
    let mut earlier = sqlx::migrate::Migrator::DEFAULT;
    earlier.migrations = Cow::Owned(
        full.migrations
            .iter()
            .filter(|migration| migration.description != MIGRATION_DESCRIPTION)
            .cloned()
            .collect(),
    );
    earlier.run(&pool).await.unwrap();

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

    // 1. A workspace that activated both shipped packs before the migration and mapped a control.
    let legacy = sign_in(&pool, &app, "legacy", "operator", Role::Operator).await;
    activate(&app, &legacy, "legacy", ISO, "act-iso", true).await;
    activate(&app, &legacy, "legacy", SOC2, "act-soc2", true).await;
    let (status, created) = call(
        &app,
        "/api/controls",
        Some(&legacy),
        Some(json!({
            "workspaceId": "legacy", "memberId": "operator", "requestId": "ctrl-1",
            "title": "Regulator contact list", "objective": "Keep authority contacts current.",
            "scope": "Company", "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    let (status, mapped) = call(
        &app,
        &format!("{ISO}/mappings"),
        Some(&legacy),
        Some(json!({
            "workspaceId": "legacy", "memberId": "operator", "requestId": "map-a55",
            "requirementIdentifier": "A.5.5", "controlId": control
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");
    rewind_shipped_packs(&pool, "legacy", true).await;

    // 2. A workspace with one edited title on ISO, unedited SOC 2, and a custom pack sharing the
    //    ISO framework/edition slug and an old heading.
    let customized = sign_in(&pool, &app, "customized", "operator", Role::Operator).await;
    activate(&app, &customized, "customized", ISO, "act-iso", true).await;
    activate(&app, &customized, "customized", SOC2, "act-soc2", true).await;
    rewind_shipped_packs(&pool, "customized", true).await;
    let custom_title = "Workspace custom authorities heading";
    sqlx::query(
        "UPDATE framework_pack_requirements r
         SET title = $2
         FROM framework_packs p
         WHERE (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
           AND p.workspace_id = $1 AND p.origin = 'shipped'
           AND p.framework = 'iso-iec-27001' AND p.edition = '2022'
           AND r.identifier = 'A.5.5'",
    )
    .bind("customized")
    .bind(custom_title)
    .execute(&pool)
    .await
    .unwrap();
    let (status, imported) = call(
        &app,
        &format!("{PACKS}/imports"),
        Some(&customized),
        Some(json!({
            "workspaceId": "customized", "memberId": "operator", "requestId": "custom-iso",
            "format": "csv", "content": "identifier,title,parent\n5,Leadership,\n",
            "framework": "iso-iec-27001", "name": "Custom ISO", "edition": "2022",
            "sourceNote": "Internal", "licenceNote": "Internal"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let custom_pack_digest =
        stored_digest(&pool, "customized", "custom", "iso-iec-27001", "2022").await;

    // 3. A workspace that activated ISO before the migration and deactivated it before upgrading.
    let deactivated = sign_in(&pool, &app, "deactivated", "operator", Role::Operator).await;
    activate(&app, &deactivated, "deactivated", ISO, "act-iso", true).await;
    rewind_shipped_packs(&pool, "deactivated", false).await;
    activate(&app, &deactivated, "deactivated", ISO, "deact-iso", false).await;

    // Before the migration runs, `legacy` reads all 48 old titles through the Frameworks API.
    let legacy_iso_before = requirements_titles(&app, &legacy, ISO).await;
    let legacy_soc2_before = requirements_titles(&app, &legacy, SOC2).await;
    for (framework, _, identifier, old_title) in OLD_TITLES {
        let before = if framework == "iso-iec-27001" {
            &legacy_iso_before
        } else {
            &legacy_soc2_before
        };
        assert_eq!(
            title_of(before, identifier),
            old_title,
            "pre-migration {framework} {identifier}"
        );
    }

    // Run the migration, then activate both packs in a fresh workspace as the shipped reference.
    full.run(&pool).await.unwrap();
    let fresh = sign_in(&pool, &app, "fresh", "operator", Role::Operator).await;
    activate(&app, &fresh, "fresh", ISO, "act-iso", true).await;
    activate(&app, &fresh, "fresh", SOC2, "act-soc2", true).await;
    let fresh_iso = requirements_titles(&app, &fresh, ISO).await;
    let fresh_soc2 = requirements_titles(&app, &fresh, SOC2).await;
    let fresh_iso_digest = stored_digest(&pool, "fresh", "shipped", "iso-iec-27001", "2022").await;
    let fresh_soc2_digest =
        stored_digest(&pool, "fresh", "shipped", "aicpa-soc2-security", "2017").await;
    assert_ne!(fresh_iso_digest, OLD_ISO_DIGEST);
    assert_ne!(fresh_soc2_digest, OLD_SOC2_DIGEST);

    // Reactivate the previously deactivated pack; it reuses its migrated stored copy.
    activate(&app, &deactivated, "deactivated", ISO, "react-iso", true).await;

    for run in 0..2 {
        if run > 0 {
            let migration = full
                .migrations
                .iter()
                .find(|migration| migration.description == MIGRATION_DESCRIPTION)
                .expect("pack headings migration must be present");
            sqlx::raw_sql(migration.sql.as_ref())
                .execute(&pool)
                .await
                .unwrap();
        }

        let legacy_iso = requirements_titles(&app, &legacy, ISO).await;
        let legacy_soc2 = requirements_titles(&app, &legacy, SOC2).await;
        assert_eq!(
            legacy_iso, fresh_iso,
            "ISO titles after migration (run {run})"
        );
        assert_eq!(
            legacy_soc2, fresh_soc2,
            "SOC 2 titles after migration (run {run})"
        );
        for (framework, _, identifier, old_title) in OLD_TITLES {
            let titles = if framework == "iso-iec-27001" {
                &legacy_iso
            } else {
                &legacy_soc2
            };
            assert_ne!(
                title_of(titles, identifier),
                old_title,
                "{framework} {identifier} kept old title on run {run}"
            );
        }
        assert_eq!(
            stored_digest(&pool, "legacy", "shipped", "iso-iec-27001", "2022").await,
            fresh_iso_digest,
            "ISO digest (run {run})"
        );
        assert_eq!(
            stored_digest(&pool, "legacy", "shipped", "aicpa-soc2-security", "2017").await,
            fresh_soc2_digest,
            "SOC 2 digest (run {run})"
        );

        let (status, for_control) = call(
            &app,
            &format!("/api/framework-packs/controls/{control}/requirements"),
            Some(&legacy),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{for_control}");
        assert_eq!(
            for_control["requirements"][0]["requirementTitle"],
            title_of(&fresh_iso, "A.5.5"),
            "control requirement title (run {run})"
        );

        let custom_iso = requirements_titles(&app, &customized, ISO).await;
        assert_eq!(title_of(&custom_iso, "A.5.5"), custom_title);
        for (identifier, expected) in &fresh_iso {
            if identifier != "A.5.5" {
                assert_eq!(
                    title_of(&custom_iso, identifier),
                    expected,
                    "customized ISO {identifier} (run {run})"
                );
            }
        }
        assert_eq!(
            stored_digest(&pool, "customized", "shipped", "iso-iec-27001", "2022").await,
            OLD_ISO_DIGEST,
            "customized ISO pack keeps its old digest (run {run})"
        );
        assert_eq!(
            requirements_titles(&app, &customized, SOC2).await,
            fresh_soc2,
            "customized workspace SOC 2 titles (run {run})"
        );
        assert_eq!(
            stored_digest(
                &pool,
                "customized",
                "shipped",
                "aicpa-soc2-security",
                "2017"
            )
            .await,
            fresh_soc2_digest,
            "customized workspace SOC 2 digest (run {run})"
        );

        let custom_pack = requirements_titles(
            &app,
            &customized,
            "/api/framework-packs/custom/iso-iec-27001/2022",
        )
        .await;
        assert_eq!(custom_pack, vec![("5".to_owned(), "Leadership".to_owned())]);
        assert_eq!(
            stored_digest(&pool, "customized", "custom", "iso-iec-27001", "2022").await,
            custom_pack_digest,
            "custom pack digest unchanged (run {run})"
        );

        assert_eq!(
            requirements_titles(&app, &deactivated, ISO).await,
            fresh_iso,
            "deactivated workspace ISO titles after reactivation (run {run})"
        );
        assert_eq!(
            stored_digest(&pool, "deactivated", "shipped", "iso-iec-27001", "2022").await,
            fresh_iso_digest,
            "deactivated workspace ISO digest (run {run})"
        );
    }

    pool.close().await;
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .execute(&base)
        .await;
}
