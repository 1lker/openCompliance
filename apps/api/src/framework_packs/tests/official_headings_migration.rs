use std::path::Path;

use axum::http::StatusCode;
use sqlx::PgPool;

use super::{
    PACKS, activation,
    official_headings_data::{PRE_MIGRATION_PACKS, PreMigrationPack},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

struct SeedOptions<'a> {
    workspace: &'a str,
    origin: &'a str,
    source_note: &'a str,
    licence_note: &'a str,
    digest: &'a str,
    request_id: &'a str,
    edited_title: Option<(&'a str, &'a str)>,
    extra_requirement: Option<(&'a str, &'a str)>,
    omit_requirement: Option<&'a str>,
}

async fn insert_pre_migration_pack(
    pool: &PgPool,
    pack: &PreMigrationPack,
    options: SeedOptions<'_>,
) -> i64 {
    let pack_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO framework_packs
            (workspace_id, origin, framework, edition, name, source_note, licence_note,
             legacy_framework, content_digest, recorded_by_member_id, request_id, source_edition)
         VALUES ($1, $2::framework_pack_origin, $3, $4, $5, $6, $7, NULL, $8, 'operator', $9, $10)
         RETURNING id",
    )
    .bind(options.workspace)
    .bind(options.origin)
    .bind(pack.framework)
    .bind(pack.edition)
    .bind(pack.name)
    .bind(options.source_note)
    .bind(options.licence_note)
    .bind(options.digest)
    .bind(options.request_id)
    .bind(pack.source_edition)
    .fetch_one(pool)
    .await
    .unwrap();

    let mut positions: Vec<i32> = Vec::with_capacity(pack.requirements.len() + 1);
    let mut identifiers: Vec<&str> = Vec::with_capacity(pack.requirements.len() + 1);
    let mut titles: Vec<&str> = Vec::with_capacity(pack.requirements.len() + 1);
    let mut parents: Vec<Option<&str>> = Vec::with_capacity(pack.requirements.len() + 1);
    let mut sections: Vec<Option<bool>> = Vec::with_capacity(pack.requirements.len() + 1);

    for (index, req) in pack.requirements.iter().enumerate() {
        if options.omit_requirement == Some(req.identifier) {
            continue;
        }
        positions.push(index as i32);
        identifiers.push(req.identifier);
        let title = match options.edited_title {
            Some((target_id, custom_title)) if target_id == req.identifier => custom_title,
            _ => req.old_title,
        };
        titles.push(title);
        parents.push(req.parent);
        sections.push(req.section);
    }
    if let Some((extra_id, extra_title)) = options.extra_requirement {
        positions.push(pack.requirements.len() as i32);
        identifiers.push(extra_id);
        titles.push(extra_title);
        parents.push(None);
        sections.push(Some(false));
    }

    sqlx::query(
        "INSERT INTO framework_pack_requirements
            (workspace_id, pack_id, position, identifier, title, parent_identifier, section)
         SELECT $1, $2, entry.position, entry.identifier, entry.title, entry.parent, entry.section
         FROM UNNEST($3::integer[], $4::text[], $5::text[], $6::text[], $7::boolean[])
           AS entry(position, identifier, title, parent, section)",
    )
    .bind(options.workspace)
    .bind(pack_id)
    .bind(&positions)
    .bind(&identifiers)
    .bind(&titles)
    .bind(&parents)
    .bind(&sections)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO framework_pack_activations
            (workspace_id, pack_id, active, recorded_by_member_id, request_id)
         VALUES ($1, $2, true, 'operator', $3)",
    )
    .bind(options.workspace)
    .bind(pack_id)
    .bind(format!("activate-{}", options.request_id))
    .execute(pool)
    .await
    .unwrap();

    pack_id
}

async fn read_pack_row(
    pool: &PgPool,
    workspace: &str,
    origin: &str,
    framework: &str,
    edition: &str,
) -> (i64, String, String, String) {
    sqlx::query_as::<_, (i64, String, String, String)>(
        "SELECT id, source_note, licence_note, content_digest
         FROM framework_packs
         WHERE workspace_id = $1
           AND origin = $2::framework_pack_origin
           AND framework = $3
           AND edition = $4",
    )
    .bind(workspace)
    .bind(origin)
    .bind(framework)
    .bind(edition)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn read_titles(pool: &PgPool, workspace: &str, pack_id: i64) -> Vec<(String, String)> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT identifier, title
         FROM framework_pack_requirements
         WHERE workspace_id = $1 AND pack_id = $2
         ORDER BY position ASC",
    )
    .bind(workspace)
    .bind(pack_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn official_pack_headings_migration_updates_unchanged_shipped_copies_only() {
    let base = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    let suffix = access::random_token().unwrap().to_lowercase();
    let name: String = format!("oc_official_headings_{suffix}")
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

    let body = async {
        let full = &open_compliance_migrations::MIGRATOR;
        let is_headings_migration = |migration: &sqlx::migrate::Migration| {
            migration.description.replace('_', " ") == "official pack headings"
        };
        let headings_sql = full
            .migrations
            .iter()
            .find(|migration| is_headings_migration(migration))
            .map(|migration| migration.sql.clone());
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
        earlier.migrations = std::borrow::Cow::Owned(
            full.migrations
                .iter()
                .filter(|migration| !is_headings_migration(migration))
                .cloned()
                .collect(),
        );
        earlier.run(&pool).await.unwrap();

        assert_eq!(
            PRE_MIGRATION_PACKS.len(),
            8,
            "official pack headings migration must cover all eight packs"
        );
        let covered_frameworks: Vec<&str> = PRE_MIGRATION_PACKS
            .iter()
            .map(|pack| pack.framework)
            .collect();
        assert_eq!(
            covered_frameworks,
            [
                "tr-kvkk",
                "au-essential-eight",
                "eu-nis2",
                "eu-dora",
                "eu-ai-act",
                "eu-cra",
                "uk-gdpr",
                "uk-cyber-essentials",
            ]
        );

        let token = access::random_token().unwrap();
        let legacy_ws = format!("legacy-{token}");
        let fresh_ws = format!("fresh-{token}");
        let edited_source_ws = format!("edited-src-{token}");
        let edited_licence_ws = format!("edited-lic-{token}");
        let edited_digest_ws = format!("edited-dig-{token}");
        let edited_title_ws = format!("edited-ttl-{token}");
        let edited_extra_ws = format!("edited-ext-{token}");
        let edited_deleted_ws = format!("edited-del-{token}");

        for workspace in [
            legacy_ws.as_str(),
            fresh_ws.as_str(),
            edited_source_ws.as_str(),
            edited_licence_ws.as_str(),
            edited_digest_ws.as_str(),
            edited_title_ws.as_str(),
            edited_extra_ws.as_str(),
            edited_deleted_ws.as_str(),
        ] {
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(workspace)
                .execute(&pool)
                .await
                .unwrap();
        }

        // Seed pre-migration unedited shipped copies for every updated pack in legacy_ws.
        for pack in PRE_MIGRATION_PACKS {
            insert_pre_migration_pack(
                &pool,
                pack,
                SeedOptions {
                    workspace: &legacy_ws,
                    origin: "shipped",
                    source_note: pack.old_source_note,
                    licence_note: pack.old_licence_note,
                    digest: pack.old_digest,
                    request_id: &format!("shipped-{}", pack.framework),
                    edited_title: None,
                    extra_requirement: None,
                    omit_requirement: None,
                },
            )
            .await;
        }

        // Seed a custom pack carrying the exact same framework, edition, old notes, old digest,
        // and old titles as the first pack.
        let sample = &PRE_MIGRATION_PACKS[0];
        let custom_pack_id = insert_pre_migration_pack(
            &pool,
            sample,
            SeedOptions {
                workspace: &legacy_ws,
                origin: "custom",
                source_note: sample.old_source_note,
                licence_note: sample.old_licence_note,
                digest: sample.old_digest,
                request_id: "custom-sample",
                edited_title: None,
                extra_requirement: None,
                omit_requirement: None,
            },
        )
        .await;

        // Seed six workspace-edited shipped copies that must remain completely untouched:
        // edited source_note, edited licence_note, edited content_digest, edited requirement title,
        // an extra requirement row, and a deleted requirement row.
        let edited_pack_0 = &PRE_MIGRATION_PACKS[0];
        let edited_pack_1 = &PRE_MIGRATION_PACKS[1 % PRE_MIGRATION_PACKS.len()];
        let edited_pack_2 = &PRE_MIGRATION_PACKS[2 % PRE_MIGRATION_PACKS.len()];
        let edited_pack_3 = &PRE_MIGRATION_PACKS[3 % PRE_MIGRATION_PACKS.len()];
        let edited_pack_4 = &PRE_MIGRATION_PACKS[4 % PRE_MIGRATION_PACKS.len()];
        let edited_pack_5 = &PRE_MIGRATION_PACKS[5 % PRE_MIGRATION_PACKS.len()];
        let edited_req_id = edited_pack_3.requirements[0].identifier;
        let deleted_req_id = edited_pack_5
            .requirements
            .iter()
            .rev()
            .find(|candidate| {
                !edited_pack_5
                    .requirements
                    .iter()
                    .any(|other| other.parent == Some(candidate.identifier))
            })
            .unwrap()
            .identifier;
        const CUSTOM_SOURCE_NOTE: &str = "Workspace custom source note.";
        const CUSTOM_LICENCE_NOTE: &str = "Workspace custom licence note.";
        const CUSTOM_DIGEST: &str =
            "0000000000000000000000000000000000000000000000000000000000000000";
        const CUSTOM_TITLE: &str = "Workspace custom heading";
        const EXTRA_REQ_ID: &str = "WORKSPACE-EXTRA-1";
        const EXTRA_REQ_TITLE: &str = "Workspace added requirement";

        let edited_source_id = insert_pre_migration_pack(
            &pool,
            edited_pack_0,
            SeedOptions {
                workspace: &edited_source_ws,
                origin: "shipped",
                source_note: CUSTOM_SOURCE_NOTE,
                licence_note: edited_pack_0.old_licence_note,
                digest: edited_pack_0.old_digest,
                request_id: "edited-source",
                edited_title: None,
                extra_requirement: None,
                omit_requirement: None,
            },
        )
        .await;
        let edited_licence_id = insert_pre_migration_pack(
            &pool,
            edited_pack_1,
            SeedOptions {
                workspace: &edited_licence_ws,
                origin: "shipped",
                source_note: edited_pack_1.old_source_note,
                licence_note: CUSTOM_LICENCE_NOTE,
                digest: edited_pack_1.old_digest,
                request_id: "edited-licence",
                edited_title: None,
                extra_requirement: None,
                omit_requirement: None,
            },
        )
        .await;
        let edited_digest_id = insert_pre_migration_pack(
            &pool,
            edited_pack_2,
            SeedOptions {
                workspace: &edited_digest_ws,
                origin: "shipped",
                source_note: edited_pack_2.old_source_note,
                licence_note: edited_pack_2.old_licence_note,
                digest: CUSTOM_DIGEST,
                request_id: "edited-digest",
                edited_title: None,
                extra_requirement: None,
                omit_requirement: None,
            },
        )
        .await;
        let edited_title_id = insert_pre_migration_pack(
            &pool,
            edited_pack_3,
            SeedOptions {
                workspace: &edited_title_ws,
                origin: "shipped",
                source_note: edited_pack_3.old_source_note,
                licence_note: edited_pack_3.old_licence_note,
                digest: edited_pack_3.old_digest,
                request_id: "edited-title",
                edited_title: Some((edited_req_id, CUSTOM_TITLE)),
                extra_requirement: None,
                omit_requirement: None,
            },
        )
        .await;
        let edited_extra_id = insert_pre_migration_pack(
            &pool,
            edited_pack_4,
            SeedOptions {
                workspace: &edited_extra_ws,
                origin: "shipped",
                source_note: edited_pack_4.old_source_note,
                licence_note: edited_pack_4.old_licence_note,
                digest: edited_pack_4.old_digest,
                request_id: "edited-extra",
                edited_title: None,
                extra_requirement: Some((EXTRA_REQ_ID, EXTRA_REQ_TITLE)),
                omit_requirement: None,
            },
        )
        .await;
        let edited_deleted_id = insert_pre_migration_pack(
            &pool,
            edited_pack_5,
            SeedOptions {
                workspace: &edited_deleted_ws,
                origin: "shipped",
                source_note: edited_pack_5.old_source_note,
                licence_note: edited_pack_5.old_licence_note,
                digest: edited_pack_5.old_digest,
                request_id: "edited-deleted",
                edited_title: None,
                extra_requirement: None,
                omit_requirement: Some(deleted_req_id),
            },
        )
        .await;

        // Run the official pack headings migration.
        full.run(&pool).await.unwrap();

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
        let fresh_op = sign_in(&pool, &app, &fresh_ws, "operator", Role::Operator).await;
        let legacy_op = sign_in(&pool, &app, &legacy_ws, "operator", Role::Operator).await;

        // Activate every pack freshly so fresh_ws holds the canonical live shipped catalogue rows.
        for pack in PRE_MIGRATION_PACKS {
            let path = format!(
                "{PACKS}/shipped/{}/{}/activation",
                pack.framework, pack.edition
            );
            let (status, body) = call(
                &app,
                &path,
                Some(&fresh_op),
                Some(activation(
                    &fresh_ws,
                    &format!("fresh-{}", pack.framework),
                    true,
                )),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{}: {body}", pack.framework);
        }

        let expected_old_titles = |pack: &PreMigrationPack| -> Vec<(String, String)> {
            pack.requirements
                .iter()
                .map(|req| (req.identifier.to_owned(), req.old_title.to_owned()))
                .collect()
        };

        for run in 0..2 {
            if run > 0 {
                let sql = headings_sql
                    .as_deref()
                    .expect("official_pack_headings migration must exist");
                let rerun = sqlx::raw_sql(sql).execute(&pool).await.unwrap();
                assert_eq!(
                    rerun.rows_affected(),
                    0,
                    "second migration run changed rows"
                );
            }

            let (status, legacy_list) = call(&app, PACKS, Some(&legacy_op), None).await;
            assert_eq!(status, StatusCode::OK, "run {run}: {legacy_list}");

            for pack in PRE_MIGRATION_PACKS {
                let (fresh_id, fresh_src, fresh_lic, fresh_dig) =
                    read_pack_row(&pool, &fresh_ws, "shipped", pack.framework, pack.edition).await;
                let (legacy_id, legacy_src, legacy_lic, legacy_dig) =
                    read_pack_row(&pool, &legacy_ws, "shipped", pack.framework, pack.edition).await;
                assert_ne!(
                    fresh_dig, pack.old_digest,
                    "run {run}: {} digest did not change from pre-migration",
                    pack.framework
                );
                assert_eq!(
                    (
                        legacy_src.as_str(),
                        legacy_lic.as_str(),
                        legacy_dig.as_str()
                    ),
                    (fresh_src.as_str(), fresh_lic.as_str(), fresh_dig.as_str()),
                    "run {run}: shipped {} pack notes/digest mismatch",
                    pack.framework
                );

                let fresh_titles = read_titles(&pool, &fresh_ws, fresh_id).await;
                let legacy_titles = read_titles(&pool, &legacy_ws, legacy_id).await;
                assert_eq!(
                    legacy_titles, fresh_titles,
                    "run {run}: shipped {} requirement titles mismatch in DB",
                    pack.framework
                );

                // Verify the API pack summary and requirement view agree with fresh_ws too.
                let listed = legacy_list["packs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|item| item["origin"] == "shipped" && item["framework"] == pack.framework)
                    .unwrap();
                assert_eq!(
                    listed["sourceNote"], fresh_src,
                    "run {run}: {}",
                    pack.framework
                );
                assert_eq!(
                    listed["licenceNote"], fresh_lic,
                    "run {run}: {}",
                    pack.framework
                );

                let reqs_path = format!(
                    "{PACKS}/shipped/{}/{}/requirements",
                    pack.framework, pack.edition
                );
                let (status, fresh_view) = call(&app, &reqs_path, Some(&fresh_op), None).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "run {run}: fresh {}",
                    pack.framework
                );
                let (status, legacy_view) = call(&app, &reqs_path, Some(&legacy_op), None).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "run {run}: legacy {}",
                    pack.framework
                );
                let extract = |view: &serde_json::Value| -> Vec<(String, String)> {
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
                };
                assert_eq!(
                    extract(&legacy_view),
                    extract(&fresh_view),
                    "run {run}: shipped {} API requirements mismatch",
                    pack.framework
                );
            }

            // Custom pack must stay untouched (notes, digest, and all titles).
            let (_, custom_src, custom_lic, custom_dig) = read_pack_row(
                &pool,
                &legacy_ws,
                "custom",
                sample.framework,
                sample.edition,
            )
            .await;
            assert_eq!(
                (
                    custom_src.as_str(),
                    custom_lic.as_str(),
                    custom_dig.as_str()
                ),
                (
                    sample.old_source_note,
                    sample.old_licence_note,
                    sample.old_digest,
                ),
                "run {run}: custom pack notes/digest changed"
            );
            assert_eq!(
                read_titles(&pool, &legacy_ws, custom_pack_id).await,
                expected_old_titles(sample),
                "run {run}: custom pack titles changed"
            );

            // Edited source_note must stay untouched.
            let (_, src, lic, dig) = read_pack_row(
                &pool,
                &edited_source_ws,
                "shipped",
                edited_pack_0.framework,
                edited_pack_0.edition,
            )
            .await;
            assert_eq!(
                (src.as_str(), lic.as_str(), dig.as_str()),
                (
                    CUSTOM_SOURCE_NOTE,
                    edited_pack_0.old_licence_note,
                    edited_pack_0.old_digest,
                ),
                "run {run}: edited source_note pack changed"
            );
            assert_eq!(
                read_titles(&pool, &edited_source_ws, edited_source_id).await,
                expected_old_titles(edited_pack_0),
                "run {run}: edited source_note titles changed"
            );

            // Edited licence_note must stay untouched.
            let (_, src, lic, dig) = read_pack_row(
                &pool,
                &edited_licence_ws,
                "shipped",
                edited_pack_1.framework,
                edited_pack_1.edition,
            )
            .await;
            assert_eq!(
                (src.as_str(), lic.as_str(), dig.as_str()),
                (
                    edited_pack_1.old_source_note,
                    CUSTOM_LICENCE_NOTE,
                    edited_pack_1.old_digest,
                ),
                "run {run}: edited licence_note pack changed"
            );
            assert_eq!(
                read_titles(&pool, &edited_licence_ws, edited_licence_id).await,
                expected_old_titles(edited_pack_1),
                "run {run}: edited licence_note titles changed"
            );

            // Edited content_digest must stay untouched.
            let (_, src, lic, dig) = read_pack_row(
                &pool,
                &edited_digest_ws,
                "shipped",
                edited_pack_2.framework,
                edited_pack_2.edition,
            )
            .await;
            assert_eq!(
                (src.as_str(), lic.as_str(), dig.as_str()),
                (
                    edited_pack_2.old_source_note,
                    edited_pack_2.old_licence_note,
                    CUSTOM_DIGEST,
                ),
                "run {run}: edited digest pack changed"
            );
            assert_eq!(
                read_titles(&pool, &edited_digest_ws, edited_digest_id).await,
                expected_old_titles(edited_pack_2),
                "run {run}: edited digest titles changed"
            );

            // Edited requirement title must be preserved and prevent pack mutation.
            let (_, src, lic, dig) = read_pack_row(
                &pool,
                &edited_title_ws,
                "shipped",
                edited_pack_3.framework,
                edited_pack_3.edition,
            )
            .await;
            assert_eq!(
                (src.as_str(), lic.as_str(), dig.as_str()),
                (
                    edited_pack_3.old_source_note,
                    edited_pack_3.old_licence_note,
                    edited_pack_3.old_digest,
                ),
                "run {run}: edited title pack notes/digest changed"
            );
            let mut expected_edited_titles = expected_old_titles(edited_pack_3);
            expected_edited_titles[0].1 = CUSTOM_TITLE.to_owned();
            assert_eq!(
                read_titles(&pool, &edited_title_ws, edited_title_id).await,
                expected_edited_titles,
                "run {run}: edited title pack requirements changed"
            );

            // Extra requirement row must keep the pack untouched.
            let (_, src, lic, dig) = read_pack_row(
                &pool,
                &edited_extra_ws,
                "shipped",
                edited_pack_4.framework,
                edited_pack_4.edition,
            )
            .await;
            assert_eq!(
                (src.as_str(), lic.as_str(), dig.as_str()),
                (
                    edited_pack_4.old_source_note,
                    edited_pack_4.old_licence_note,
                    edited_pack_4.old_digest,
                ),
                "run {run}: edited extra-requirement pack notes/digest changed"
            );
            let mut expected_extra_titles = expected_old_titles(edited_pack_4);
            expected_extra_titles.push((EXTRA_REQ_ID.to_owned(), EXTRA_REQ_TITLE.to_owned()));
            assert_eq!(
                read_titles(&pool, &edited_extra_ws, edited_extra_id).await,
                expected_extra_titles,
                "run {run}: edited extra-requirement pack titles changed"
            );

            // Deleted requirement row must keep the pack untouched.
            let (_, src, lic, dig) = read_pack_row(
                &pool,
                &edited_deleted_ws,
                "shipped",
                edited_pack_5.framework,
                edited_pack_5.edition,
            )
            .await;
            assert_eq!(
                (src.as_str(), lic.as_str(), dig.as_str()),
                (
                    edited_pack_5.old_source_note,
                    edited_pack_5.old_licence_note,
                    edited_pack_5.old_digest,
                ),
                "run {run}: edited deleted-requirement pack notes/digest changed"
            );
            let expected_deleted_titles: Vec<(String, String)> = expected_old_titles(edited_pack_5)
                .into_iter()
                .filter(|(id, _)| id != deleted_req_id)
                .collect();
            assert_eq!(
                read_titles(&pool, &edited_deleted_ws, edited_deleted_id).await,
                expected_deleted_titles,
                "run {run}: edited deleted-requirement pack titles changed"
            );
        }
    };

    let outcome = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(body)).await;
    pool.close().await;
    // Drop without WITH (FORCE): a non-superuser role with CREATEDB fails with 42501 if
    // WITH (FORCE) tries to terminate an autovacuum worker, whereas plain DROP DATABASE lets
    // PostgreSQL cancel autovacuum internally after `pool.close().await`.
    sqlx::query(&format!("DROP DATABASE {name}"))
        .execute(&base)
        .await
        .unwrap();
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}
