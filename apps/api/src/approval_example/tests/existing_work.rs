//! An example database that people already used must start with the program: the work they did
//! stays as it is and the rest of the program is added around it, on the first start and on
//! every later one. Each test starts from the example as it was before the program existed (the
//! role content only), does one thing a person does in the example, and starts the app twice.

use std::{fs, future::Future, path::Path};

use axum::{Router, http::StatusCode};
use chrono::{Days, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    super::{
        WORKSPACE,
        content::{self, Pending},
        demo_pack, evidence_readiness, program, program_content as text, roster,
    },
    get, items, member_call, seeded_counts, state, switch_to,
};
use crate::{AppState, control_register::starter_controls::library, evidence_store::EvidenceStore};

struct Example {
    _documents: tempfile::TempDir,
    pool: PgPool,
    state: AppState,
    app: Router,
}

/// The example as an earlier version left it: migrated, with its roster and role content and
/// without the program, and private document storage ready for the document.
async fn with_example_before_the_program<F, Fut>(body: F)
where
    F: FnOnce(Example) -> Fut,
    Fut: Future<Output = ()>,
{
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR),
        "oc_example",
        |pool| async move {
            super::super::seed(&pool, None).await.unwrap();

            let documents = tempfile::tempdir().unwrap();
            let mut state = state(&pool, true);
            state.evidence_store =
                Some(EvidenceStore::create(documents.path().join("evidence")).unwrap());
            content::run(
                &state,
                Pending {
                    roles: true,
                    program: false,
                    document: false,
                    evidence: false,
                    connectors: false,
                    samples: false,
                    privacy: false,
                    templates: false,
                    requests: false,
                    test_owner: false,
                    operations: false,
                    signals: false,
                    assets: false,
                    prowler: false,
                },
            )
            .await
            .unwrap();
            let app = crate::app(state.clone(), Path::new("unused"));
            body(Example {
                _documents: documents,
                pool,
                state,
                app,
            })
            .await;
        },
    )
    .await;
}

impl Example {
    async fn cookie(&self, member: &'static str) -> String {
        super::session_cookie(&switch_to(&self.app, None, member).await)
    }

    async fn post(&self, member: &'static str, path: &str, extra: Value) -> Value {
        let cookie = self.cookie(member).await;
        let mut body = json!({
            "workspaceId": WORKSPACE, "memberId": member, "requestId": "person-did-this",
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, response) = member_call(&self.app, &cookie, path, body).await;
        assert!(status.is_success(), "{path}: {status} {response}");
        response
    }

    async fn activate_soc_2(&self) {
        self.post(
            roster::OPERATOR,
            &format!(
                "/api/framework-packs/shipped/{}/{}/activation",
                text::FRAMEWORK,
                text::EDITION
            ),
            json!({ "active": true }),
        )
        .await;
    }

    /// The control an entry of the starter library was adopted as.
    async fn control_of(&self, entry: &str) -> String {
        let operator = self.cookie(roster::OPERATOR).await;
        let library = get(&self.app, &operator, "/api/starter-controls").await;
        items(&library, "entries")
            .iter()
            .find(|candidate| candidate["id"] == entry)
            .and_then(|candidate| candidate["controlId"].as_str())
            .unwrap()
            .to_owned()
    }

    async fn adopt(&self, entries: &[&str]) {
        let operator = self.cookie(roster::OPERATOR).await;
        let library = get(&self.app, &operator, "/api/starter-controls").await;
        self.post(
            roster::OPERATOR,
            "/api/starter-controls/adoptions",
            json!({
                "libraryVersion": library["version"],
                "packs": [{ "framework": text::FRAMEWORK, "edition": text::EDITION }],
                "entryIds": entries,
                "ownerMemberId": roster::OPERATOR,
            }),
        )
        .await;
    }

    /// Revises a control without changing what it says, with its next review a month out.
    async fn revise(&self, control: &str) {
        let operator = self.cookie(roster::OPERATOR).await;
        let history = get(
            &self.app,
            &operator,
            &format!("/api/controls/{control}/revisions"),
        )
        .await;
        let original = items(&history, "revisions")
            .iter()
            .find(|revision| revision["revision"] == 1)
            .unwrap();
        let mut body = json!({
            "nextReviewOn": Utc::now().date_naive() + Days::new(30),
            "expectedRevision": 1,
        });
        for field in text::DEFINITION_FIELDS {
            body[field] = original[field].clone();
        }
        self.post(
            roster::OPERATOR,
            &format!("/api/controls/{control}/revisions"),
            body,
        )
        .await;
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(WORKSPACE)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Starts the app on the database and starts it again: both starts succeed, and the second
    /// one writes nothing.
    async fn start_twice(&self) {
        content::seed(&self.state).await.unwrap();
        let first = seeded_counts(&self.pool).await;
        content::seed(&self.state).await.unwrap();
        assert_eq!(seeded_counts(&self.pool).await, first);
    }

    /// Everything the program adds is there, whatever the person did before.
    async fn assert_program_complete(&self) {
        assert!(program::seeded(&self.pool).await.unwrap());
        assert!(program::document_seeded(&self.pool).await.unwrap());
        for (table, expected) in [
            ("program_risks", 5),
            ("program_scope_entries", 5),
            ("program_applicability_statements", 1),
            // The access review register and the documents behind the starter list's readiness.
            (
                "evidence_documents",
                1 + evidence_readiness::DOCUMENTS as i64,
            ),
        ] {
            assert_eq!(
                self.count(&format!(
                    "SELECT count(*) FROM {table} WHERE workspace_id = $1"
                ))
                .await,
                expected,
                "{table}"
            );
        }
        let packs: Vec<(&str, &str)> = std::iter::once((text::FRAMEWORK, text::EDITION))
            .chain(
                text::MORE_FRAMEWORKS
                    .iter()
                    .map(|(framework, edition, _)| (*framework, *edition)),
            )
            .collect();
        let mapped = library::require_valid()
            .unwrap()
            .entries
            .iter()
            .filter(|entry| {
                entry.mappings.iter().any(|mapping| {
                    packs.iter().any(|(framework, edition)| {
                        mapping.framework == *framework && mapping.edition == *edition
                    })
                })
            })
            .count();
        assert_eq!(
            self.count(
                "SELECT count(*) FROM control_adoption_entries
                 WHERE workspace_id = $1 AND control_id IS NOT NULL"
            )
            .await,
            i64::try_from(mapped).unwrap(),
            "every starter control of the example's frameworks is adopted exactly once"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_example_whose_operator_already_activated_soc_2_starts_with_the_program() {
    with_example_before_the_program(|example| async move {
        example.activate_soc_2().await;

        example.start_twice().await;

        example.assert_program_complete().await;
        assert_eq!(
            example
                .count("SELECT count(*) FROM framework_pack_activations WHERE workspace_id = $1")
                .await,
            1 + i64::try_from(text::MORE_FRAMEWORKS.len()).unwrap(),
            "the SOC 2 activation stays the operator's own"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM framework_pack_activations
                 WHERE workspace_id = $1 AND request_id = $2"
            )
            .bind(WORKSPACE)
            .bind(text::ACTIVATION_REQUEST)
            .fetch_one(&example.pool)
            .await
            .unwrap(),
            0
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_example_whose_operator_already_adopted_and_revised_starter_controls_starts_with_the_program()
 {
    with_example_before_the_program(|example| async move {
        example.activate_soc_2().await;
        example
            .adopt(&[text::CHANGE_APPROVAL_ENTRY, text::ACCESS_REVIEW_ENTRY])
            .await;
        let change_control = example.control_of(text::CHANGE_APPROVAL_ENTRY).await;
        example.revise(&change_control).await;

        example.start_twice().await;

        example.assert_program_complete().await;
        let revisions: Vec<i32> = sqlx::query_scalar(
            "SELECT DISTINCT control_revision FROM control_scope_links
             WHERE workspace_id = $1 AND control_id = $2::bigint",
        )
        .bind(WORKSPACE)
        .bind(&change_control)
        .fetch_all(&example.pool)
        .await
        .unwrap();
        assert_eq!(
            revisions,
            [2],
            "the program builds on the operator's revision of the control"
        );
        let access_control = example.control_of(text::ACCESS_REVIEW_ENTRY).await;
        let operator = example.cookie(roster::OPERATOR).await;
        let history = get(
            &example.app,
            &operator,
            &format!("/api/controls/{access_control}/revisions"),
        )
        .await;
        assert_eq!(items(&history, "revisions").len(), 2);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_example_whose_tester_already_recorded_the_report_starts_with_the_program() {
    with_example_before_the_program(|example| async move {
        let finding: String = sqlx::query_scalar(
            "SELECT id FROM external_findings WHERE workspace_id = $1 AND request_id = $2",
        )
        .bind(WORKSPACE)
        .bind(text::FINDING_REQUEST)
        .fetch_one(&example.pool)
        .await
        .unwrap();
        example
            .post(
                roster::TESTER,
                &format!("/api/external-findings/{finding}/reports"),
                json!({
                    "assessedOn": Utc::now().date_naive() - Days::new(3),
                    "documentReference": "tester-own-report.pdf",
                    "documentDigest": format!("sha256:{}", "ab".repeat(32)),
                    "outcome": "finding_confirmed",
                    "summary": "Synthetic report the tester recorded before the program existed.",
                }),
            )
            .await;

        example.start_twice().await;

        example.assert_program_complete().await;
        let reports: Vec<String> = sqlx::query_scalar(
            "SELECT request_id FROM external_finding_reports WHERE workspace_id = $1",
        )
        .bind(WORKSPACE)
        .fetch_all(&example.pool)
        .await
        .unwrap();
        assert_eq!(reports, ["person-did-this"]);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_example_whose_reviewer_already_resolved_the_follow_up_starts_with_the_program() {
    with_example_before_the_program(|example| async move {
        let (engagement, follow_up, follow_up_check): (String, String, String) = sqlx::query_as(
            "SELECT engagement_id, id::text, check_id FROM audit_engagement_feedback
             WHERE workspace_id = $1 AND kind = 'follow_up'",
        )
        .bind(WORKSPACE)
        .fetch_one(&example.pool)
        .await
        .unwrap();
        let reviewer = example.cookie(roster::REVIEWER).await;
        let detail = get(
            &example.app,
            &reviewer,
            &format!("/api/audit-engagements/{engagement}"),
        )
        .await;
        let decided = items(&detail, "selections")
            .iter()
            .find(|selection| selection["checkId"] != follow_up_check.as_str())
            .unwrap();
        let feedback = format!("/api/audit-engagements/{engagement}/feedback");
        example
            .post(
                roster::REVIEWER,
                &feedback,
                json!({
                    "action": "disposition", "selection": decided,
                    "disposition": "accepted", "rationale": "Synthetic decision made before the program.",
                }),
            )
            .await;
        let (status, resolved) = member_call(
            &example.app,
            &reviewer,
            &feedback,
            json!({
                "workspaceId": WORKSPACE, "memberId": roster::REVIEWER,
                "requestId": "person-resolved-it", "action": "resolution",
                "followUpId": follow_up, "note": "Synthetic resolution before the program.",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{resolved}");

        example.start_twice().await;

        example.assert_program_complete().await;
        let kinds: Vec<(String, i64)> = sqlx::query_as(
            "SELECT kind::text, count(*) FROM audit_engagement_feedback
             WHERE workspace_id = $1 AND kind <> 'follow_up' GROUP BY kind ORDER BY kind",
        )
        .bind(WORKSPACE)
        .fetch_all(&example.pool)
        .await
        .unwrap();
        assert_eq!(
            kinds,
            [("disposition".to_owned(), 2), ("resolution".to_owned(), 1)],
            "the reviewer's decision on one check and the resolution stay; the program decides the other check and does not answer a resolved follow-up"
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_example_program_resumes_when_its_document_storage_appears_later() {
    with_example_before_the_program(|example| async move {
        let mut without_storage = example.state.clone();
        without_storage.evidence_store = None;

        content::seed(&without_storage).await.unwrap();
        assert!(program::seeded(&example.pool).await.unwrap());
        assert!(!program::document_seeded(&example.pool).await.unwrap());
        let without_document = seeded_counts(&example.pool).await;
        content::seed(&without_storage).await.unwrap();
        assert_eq!(seeded_counts(&example.pool).await, without_document);

        example.start_twice().await;
        example.assert_program_complete().await;

        // A later pack can change bytes and metadata without replaying a conflicting request.
        let pack_dir = tempfile::tempdir().unwrap();
        let file = pack_dir.path().join("review.txt");
        let manifest_path = pack_dir.path().join("manifest.json");
        let mut entry = json!({
            "key": "review", "title": "Original review", "source": "evidence/review.txt",
            "output": "review.txt", "render": "copy", "classification": "internal",
            "ownerRole": "operator", "kind": "evidence", "starterEntry": "access-review",
            "libraryItemId": "access-review/access-review-records"
        });
        fs::write(&file, "Original synthetic review.\n").unwrap();
        fs::write(&manifest_path, serde_json::to_vec(&json!({"files": [entry.clone()]})).unwrap()).unwrap();
        let limits = open_compliance_controls::evidence_documents::settings::DocumentLimits::default();
        let load = || demo_pack::load(pack_dir.path(), &limits).unwrap();
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        let first = seeded_counts(&example.pool).await;
        let original: (String, String) = sqlx::query_as(
            "SELECT id::text, title FROM evidence_documents WHERE workspace_id=$1 AND request_id='example-pack-review'"
        ).bind(WORKSPACE).fetch_one(&example.pool).await.unwrap();
        let pin_count = example.count("SELECT count(*) FROM control_document_pins WHERE workspace_id=$1 AND request_id='example-pack-review-pin'").await;
        assert_eq!(pin_count, 1);
        fs::write(&file, "Changed synthetic review.\n").unwrap();
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        assert_eq!(seeded_counts(&example.pool).await, first);
        entry["title"] = json!("Changed review");
        fs::write(&manifest_path, serde_json::to_vec(&json!({"files": [entry.clone()]})).unwrap()).unwrap();
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        assert_eq!(seeded_counts(&example.pool).await, first);
        let retained: (String, String) = sqlx::query_as(
            "SELECT id::text, title FROM evidence_documents WHERE workspace_id=$1 AND request_id='example-pack-review'"
        ).bind(WORKSPACE).fetch_one(&example.pool).await.unwrap();
        assert_eq!(retained, original);
        assert_eq!(example.count("SELECT count(*) FROM control_document_pins WHERE workspace_id=$1 AND request_id='example-pack-review-pin'").await, 1);
        // Simulate a stop after the document was written but before its item pin was recorded.
        sqlx::query("DELETE FROM control_evidence_item_documents WHERE workspace_id=$1 AND pin_id IN (SELECT id FROM control_document_pins WHERE workspace_id=$1 AND request_id='example-pack-review-pin')")
            .bind(WORKSPACE).execute(&example.pool).await.unwrap();
        sqlx::query("DELETE FROM control_document_pins WHERE workspace_id=$1 AND request_id='example-pack-review-pin'")
            .bind(WORKSPACE).execute(&example.pool).await.unwrap();
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        assert_eq!(example.count("SELECT count(*) FROM evidence_documents WHERE workspace_id=$1 AND request_id='example-pack-review'").await, 1);
        assert_eq!(example.count("SELECT count(*) FROM control_document_pins WHERE workspace_id=$1 AND request_id='example-pack-review-pin'").await, 1);
        fs::write(pack_dir.path().join("new.txt"), "New synthetic evidence.\n").unwrap();
        let new_entry = json!({"key":"new", "title":"New evidence", "source":"evidence/new.txt", "output":"new.txt", "render":"copy", "classification":"internal", "ownerRole":"operator", "kind":"evidence"});
        fs::write(&manifest_path, serde_json::to_vec(&json!({"files": [entry.clone(), new_entry.clone()]})).unwrap()).unwrap();
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        assert_eq!(example.count("SELECT count(*) FROM evidence_documents WHERE workspace_id=$1 AND request_id='example-pack-review'").await, 1);
        assert_eq!(example.count("SELECT count(*) FROM evidence_documents WHERE workspace_id=$1 AND request_id='example-pack-new'").await, 1);

        // A newly added document survives a retired evidence item without recreating its pin.
        let control = example.control_of(text::ACCESS_REVIEW_ENTRY).await;
        let operator = example.cookie(roster::OPERATOR).await;
        let listed = get(&example.app, &operator, &format!("/api/controls/{control}/evidence-items")).await;
        let item = items(&listed, "items").iter().find(|item| item["libraryItemId"] == "access-review/review-removals").unwrap();
        let mut retirement = json!({
            "workspaceId": WORKSPACE, "memberId": roster::OPERATOR, "requestId": "retire-pack-item",
            "expectedRevision": item["revision"], "status": "retired", "notApplicableReason": null,
        });
        for field in ["name", "description", "type", "cadence", "interval", "providingRole", "need", "requiredWhen", "rule"] {
            retirement[field] = item[field].clone();
        }
        let (status, retired) = member_call(&example.app, &operator,
            &format!("/api/controls/{control}/evidence-items/{}/revisions", item["id"].as_str().unwrap()), retirement).await;
        assert_eq!(status, StatusCode::CREATED, "{retired}");
        fs::write(pack_dir.path().join("retired.txt"), "Synthetic evidence for a retired item.\n").unwrap();
        let retired_entry = json!({"key":"retired", "title":"Retired item evidence", "source":"evidence/retired.txt", "output":"retired.txt", "render":"copy", "classification":"internal", "ownerRole":"operator", "kind":"evidence", "starterEntry":"access-review", "libraryItemId":"access-review/review-removals"});
        fs::write(&manifest_path, serde_json::to_vec(&json!({"files": [entry.clone(), new_entry.clone(), retired_entry.clone()]})).unwrap()).unwrap();
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        assert_eq!(example.count("SELECT count(*) FROM evidence_documents WHERE workspace_id=$1 AND request_id='example-pack-retired'").await, 1);
        assert_eq!(example.count("SELECT count(*) FROM control_document_pins WHERE workspace_id=$1 AND request_id='example-pack-retired-pin'").await, 0);
        let after_retirement = seeded_counts(&example.pool).await;
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        assert_eq!(seeded_counts(&example.pool).await, after_retirement);

        // An unknown reference is still an error and must not upload the new document.
        fs::write(pack_dir.path().join("unknown.txt"), "Synthetic unknown reference.\n").unwrap();
        let unknown = json!({"key":"unknown", "title":"Unknown item evidence", "source":"evidence/unknown.txt", "output":"unknown.txt", "render":"copy", "classification":"internal", "ownerRole":"operator", "kind":"evidence", "starterEntry":"access-review", "libraryItemId":"access-review/no-such-item"});
        fs::write(&manifest_path, serde_json::to_vec(&json!({"files": [entry, new_entry, retired_entry, unknown]})).unwrap()).unwrap();
        let pending = Pending::read(&example.state).await.unwrap();
        let failure = content::run_with_pack(&example.state, pending, Some(load())).await.err().unwrap();
        assert!(failure.to_string().contains("access-review/no-such-item"));
        assert_eq!(example.count("SELECT count(*) FROM evidence_documents WHERE workspace_id=$1 AND request_id='example-pack-unknown'").await, 0);

        // A retired control also leaves its new document unpinned, including on restart.
        let control = example.control_of(text::CHANGE_APPROVAL_ENTRY).await;
        let (status, retired) = member_call(&example.app, &operator,
            &format!("/api/controls/{control}/retire"), json!({
                "workspaceId": WORKSPACE, "memberId": roster::OPERATOR,
                "requestId": "retire-pack-control", "reason": "Synthetic control retirement."
            })).await;
        assert_eq!(status, StatusCode::CREATED, "{retired}");
        fs::write(pack_dir.path().join("retired-control.txt"), "Synthetic evidence for a retired control.\n").unwrap();
        let retired_control = json!({"key":"retired-control", "title":"Retired control evidence", "source":"evidence/retired-control.txt", "output":"retired-control.txt", "render":"copy", "classification":"internal", "ownerRole":"operator", "kind":"evidence", "starterEntry":"change-approval", "libraryItemId":"change-approval/change-management-procedure"});
        fs::write(&manifest_path, serde_json::to_vec(&json!({"files": [retired_control]})).unwrap()).unwrap();
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        assert_eq!(example.count("SELECT count(*) FROM evidence_documents WHERE workspace_id=$1 AND request_id='example-pack-retired-control'").await, 1);
        assert_eq!(example.count("SELECT count(*) FROM control_document_pins WHERE workspace_id=$1 AND request_id='example-pack-retired-control-pin'").await, 0);
        let after_control_retirement = seeded_counts(&example.pool).await;
        let pending = Pending::read(&example.state).await.unwrap();
        content::run_with_pack(&example.state, pending, Some(load())).await.unwrap();
        assert_eq!(seeded_counts(&example.pool).await, after_control_retirement);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_interrupted_program_start_resumes_without_repeating_its_writes() {
    with_example_before_the_program(|example| async move {
        let program_only = Pending {
            roles: false,
            program: true,
            document: false,
            evidence: false,
            connectors: false,
            samples: false,
            privacy: false,
            templates: false,
            requests: false,
            test_owner: false,
            operations: false,
            signals: false,
            assets: false,
            prowler: false,
        };

        content::run(&example.state, program_only).await.unwrap();
        let first = seeded_counts(&example.pool).await;
        // A start that stopped before the last write finds every other write in place and runs
        // the whole program again.
        content::run(&example.state, program_only).await.unwrap();
        assert_eq!(seeded_counts(&example.pool).await, first);

        example.start_twice().await;
        example.assert_program_complete().await;
    })
    .await;
}
