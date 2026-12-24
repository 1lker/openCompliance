//! The upgrade that divides ISO/IEC 27001 clauses 4 to 10 of a workspace that already linked
//! controls to them. `framework_pack_notes_migration_updates_unchanged_shipped_copies_only` runs it.

use super::*;

/// The migration that divides the clauses, by its description.
const MIGRATION: &str = "iso 27001 sub clauses";
/// Requirements of the framework before and after its clauses were divided.
const REQUIREMENTS_BEFORE: i64 = 100;
const REQUIREMENTS_AFTER: i64 = 118;
/// The database IDs of two controls adopted from the starter library, of which the library mapped
/// the first to its clause and an import from another tool the second, and of one the team wrote and
/// mapped itself.
type Controls = [i64; 3];

/// Migrates to just before the upgrade and gives the shipped copy of workspace `legacy` its
/// requirements of that time, a starter control mapped by the library, one mapped by an import and
/// one the team wrote itself, evidence for each, and an audit whose period has ended.
pub(super) async fn seed(pool: &PgPool) -> Controls {
    let full = &open_compliance_migrations::MIGRATOR;
    let version = full
        .migrations
        .iter()
        .find(|migration| migration.description.replace('_', " ") == MIGRATION)
        .map(|migration| migration.version)
        .expect("sub-clause migration must exist");
    let mut earlier = sqlx::migrate::Migrator::DEFAULT;
    earlier.migrations = std::borrow::Cow::Owned(
        full.migrations
            .iter()
            .filter(|migration| migration.version < version)
            .cloned()
            .collect(),
    );
    earlier.run(pool).await.unwrap();

    let pack: i64 = sqlx::query_scalar(
        "SELECT id FROM framework_packs
         WHERE workspace_id = 'legacy' AND origin = 'shipped' AND framework = 'iso-iec-27001'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let shipped: Value = serde_json::from_str(include_str!(
        "../../../framework-packs/iso-iec-27001-2022.json"
    ))
    .unwrap();
    let before = shipped["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| {
            let identifier = entry["identifier"].as_str().unwrap();
            identifier.starts_with('A') || !identifier.contains('.')
        });
    for (position, entry) in before.enumerate() {
        sqlx::query(
            "INSERT INTO framework_pack_requirements
                (workspace_id, pack_id, position, identifier, title, parent_identifier)
             VALUES ('legacy', $1, $2, $3, $4, $5)",
        )
        .bind(pack)
        .bind(position as i32)
        .bind(entry["identifier"].as_str())
        .bind(entry["title"].as_str())
        .bind(entry["parent"].as_str())
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO framework_pack_activations
            (workspace_id, pack_id, active, recorded_by_member_id, request_id)
         VALUES ('legacy', $1, true, 'operator', 'activate-iso')",
    )
    .bind(pack)
    .execute(pool)
    .await
    .unwrap();

    let mut controls = [0; 3];
    for (index, clause) in ["4", "10", "10"].into_iter().enumerate() {
        controls[index] = sqlx::query_scalar(
            "INSERT INTO program_controls
                (workspace_id, title, objective, scope, owner_member_id, applicability,
                 next_review_on, created_by_member_id, created_at, request_id)
             VALUES ('legacy', $1, 'Objective', 'Production', 'operator', 'applicable',
                     current_date + 90, 'operator', now() - interval '40 days', $1)
             RETURNING id",
        )
        .bind(format!("Control {index} of clause {clause}"))
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO framework_requirement_mappings
                (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id,
                 mapped_at, request_id)
             SELECT 'legacy', id, $1, 1, 'operator', now() - interval '40 days', $4
             FROM framework_pack_requirements
             WHERE workspace_id = 'legacy' AND pack_id = $3 AND identifier = $2",
        )
        .bind(controls[index])
        .bind(clause)
        .bind(pack)
        .bind(["adopt-scope:4", "migration:7:reqmap:10", "map-own"][index])
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO control_manual_evidence
                (workspace_id, control_id, control_revision, title, document_reference,
                 document_digest, evidence_on, recorded_at, submitted_by_member_id, request_id)
             VALUES ('legacy', $1, 1, 'Synthetic record', 'synthetic-record',
                     'sha256:' || repeat('a', 64), current_date - 30, now() - interval '30 days',
                     'operator', 'evidence-' || $2)",
        )
        .bind(controls[index])
        .bind(index.to_string())
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "WITH adoption AS (
             INSERT INTO control_adoptions
                 (workspace_id, source, library_version, owner_member_id, request_digest,
                  recorded_by_member_id, request_id)
             VALUES ('legacy', 'starter_library', 85, 'operator', repeat('a', 64), 'operator',
                     'adopt-scope')
             RETURNING id
         )
         INSERT INTO control_adoption_entries
             (workspace_id, adoption_id, position, library_entry_id, library_entry, control_id)
         SELECT 'legacy', adoption.id, entry.position, entry.id, shipped.entry, entry.control
         FROM adoption
         CROSS JOIN (VALUES (0, 'program-scope-and-context', $1), (1, 'corrective-action', $2))
              AS entry(position, id, control)
         JOIN jsonb_array_elements($3::jsonb->'entries') AS shipped(entry)
           ON shipped.entry->>'id' = entry.id",
    )
    .bind(controls[0])
    .bind(controls[1])
    .bind(include_str!("../../../starter-controls/library.json"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagements
            (id, workspace_id, title, period_from, period_until, created_by_member_id, request_id,
             request_digest, framework_pack_id)
         VALUES ('closed-iso-audit', 'legacy', 'Closed audit', current_date - 60, current_date - 9,
                 'operator', 'closed-iso-audit', sha256('closed-iso-audit'::bytea), $1)",
    )
    .bind(pack)
    .execute(pool)
    .await
    .unwrap();
    controls
}

/// The library's mapping moved, the team's stayed on its clause, and the closed audit still
/// reads the framework it was judged against.
pub(super) async fn check(app: &axum::Router, operator: &str, [starter, own, written]: Controls) {
    let (status, view) = call(app, &format!("{ISO}/requirements"), Some(operator), None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let holders = |control: i64| -> Vec<&str> {
        let control = control.to_string();
        view["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|requirement| {
                requirement["controls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|mapped| mapped["controlId"] == control)
            })
            .map(|requirement| requirement["identifier"].as_str().unwrap())
            .collect()
    };
    assert_eq!(holders(starter), ["4.1", "4.2", "4.3"]);
    assert_eq!(holders(own), ["10"]);
    assert_eq!(holders(written), ["10"]);
    assert_eq!(requirement(&view, "10")["state"], "section");
    for (clause, summed_up) in [("4", "not_met"), ("4.1", "met"), ("10", "not_met")] {
        assert_eq!(
            requirement(&view, clause)["readiness"],
            summed_up,
            "{clause}"
        );
    }

    // The control left on the clause counts for none of its sub-clauses today, but both clauses
    // stay met on the closed audit's last day.
    for (query, met, applicable) in [
        ("", 3, REQUIREMENTS_AFTER),
        ("?period=closed-iso-audit", 2, REQUIREMENTS_BEFORE),
    ] {
        let (status, read) = call(
            app,
            &format!("{ISO}/readiness{query}"),
            Some(operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{read}");
        let figure = &read["readiness"]["figure"];
        assert_eq!(
            (&figure["met"], &figure["applicable"]),
            (&json!(met), &json!(applicable)),
            "{query}: {figure}"
        );
    }

    // Only the control the team wrote itself says which starter controls could double one, also for
    // the sub-clauses of the clause it is still mapped to.
    let (status, library) = call(app, "/api/starter-controls", Some(operator), None).await;
    assert_eq!(status, StatusCode::OK, "{library}");
    let covered = |identifier: &str| json!({"framework": "iso-iec-27001", "edition": "2022", "identifier": identifier});
    assert_eq!(
        library["ownCoverage"],
        json!([covered("10"), covered("10.1"), covered("10.2")])
    );

    let (status, removed) =
        delete_call(app, &format!("{ISO}/mappings/10/{own}"), Some(operator)).await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    let restore = |request: &str, clause: &str| {
        json!({
            "workspaceId": "legacy", "memberId": "operator", "requestId": request,
            "requirementIdentifier": clause, "controlId": own.to_string()
        })
    };
    let mappings = format!("{ISO}/mappings");
    let (status, restored) =
        call(app, &mappings, Some(operator), Some(restore("undo", "10"))).await;
    assert_eq!(status, StatusCode::CREATED, "{restored}");
    let (status, refused) = call(app, &mappings, Some(operator), Some(restore("new", "9"))).await;
    assert_eq!(
        (status, &refused["error"]),
        (StatusCode::CONFLICT, &json!("requirement_is_section"))
    );
}
