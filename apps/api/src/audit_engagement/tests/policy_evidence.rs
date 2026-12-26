use open_compliance_core::canonical_json::hex_lower;
use std::io::Cursor;

use axum::http::HeaderMap;
use chrono::Days;

use super::*;
use crate::handoff_package::{
    format::{HANDOFF_FILE, MANIFEST_FILE},
    signed_app,
    test_support::{archive, files},
    verify::verify,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const POLICIES: &str = "/api/program/policies";
const MINE: &str = "/api/policy-acknowledgements";

fn app_state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    }
}

async fn get_raw_with_headers(
    app: &Router,
    path: &str,
    cookie: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = send(app, path, Some(cookie), None).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, headers, bytes.to_vec())
}

async fn get_raw(app: &Router, path: &str, cookie: &str) -> (StatusCode, Vec<u8>) {
    let (status, _, bytes) = get_raw_with_headers(app, path, cookie).await;
    (status, bytes)
}

async fn post_raw(
    app: &Router,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let response = send(app, path, Some(cookie), Some(body)).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let digest = response
        .headers()
        .get("x-package-digest")
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, digest, bytes.to_vec())
}

struct PolicyFixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    auditor: String,
    outsider: String,
    foreign_operator: String,
    foreign_reviewer: String,
}

impl PolicyFixture {
    async fn new() -> Self {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let workspace = access::random_token().unwrap();
        let foreign_workspace = access::random_token().unwrap();
        let app = signed_app(app_state(&pool), Path::new("unused"));
        let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
        let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
        let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
        let foreign_operator = sign_in(
            &app,
            &pool,
            &foreign_workspace,
            "operator",
            Role::Operator,
            None,
        )
        .await;
        let foreign_reviewer = sign_in(
            &app,
            &pool,
            &foreign_workspace,
            "auditor",
            Role::Reviewer,
            None,
        )
        .await;
        for (member, name) in [
            ("operator", "Priya Shah"),
            ("auditor", "Daniel Okafor"),
            ("outsider", "Sam Outsider"),
        ] {
            sqlx::query(
                "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
                 VALUES ($1, $2, $3)",
            )
            .bind(&workspace)
            .bind(member)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
        Self {
            pool,
            app,
            workspace,
            operator,
            auditor,
            outsider,
            foreign_operator,
            foreign_reviewer,
        }
    }

    async fn today_utc(&self) -> NaiveDate {
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn participant(&self, member_id: &str, display_name: &str) -> String {
        let cookie = sign_in(
            &self.app,
            &self.pool,
            &self.workspace,
            member_id,
            Role::Participant,
            None,
        )
        .await;
        sqlx::query(
            "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
             VALUES ($1, $2, $3)
             ON CONFLICT (workspace_id, member_id)
             DO UPDATE SET display_name = EXCLUDED.display_name",
        )
        .bind(&self.workspace)
        .bind(member_id)
        .bind(display_name)
        .execute(&self.pool)
        .await
        .unwrap();
        cookie
    }

    async fn publish_v1(&self, req: &str, title: &str, content: &str) -> String {
        let (status, created) = call(
            &self.app,
            POLICIES,
            &self.operator,
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-create"),
                "title": title,
                "content": content,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
        let (status, reviewed) = call(
            &self.app,
            &format!("{POLICIES}/{id}/revisions/1/review"),
            &self.operator,
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-review"),
                "decision": "approved",
                "reason": "Approved for audit.",
                "singleOperator": true,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{reviewed}");
        let (status, published) = call(
            &self.app,
            &format!("{POLICIES}/{id}/revisions/1/publish"),
            &self.operator,
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-publish"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{published}");
        id
    }

    async fn publish_next_material(
        &self,
        policy_id: &str,
        expected_revision: i32,
        req: &str,
        title: &str,
        content: &str,
    ) -> i32 {
        let (status, revised) = call(
            &self.app,
            &format!("{POLICIES}/{policy_id}/revisions"),
            &self.operator,
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-revise"),
                "expectedRevision": expected_revision,
                "title": title,
                "content": content,
                "changeClass": "material",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
        let next = expected_revision + 1;
        let (status, reviewed) = call(
            &self.app,
            &format!("{POLICIES}/{policy_id}/revisions/{next}/review"),
            &self.operator,
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-review"),
                "decision": "approved",
                "reason": "Approved next material revision.",
                "singleOperator": true,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{reviewed}");
        let (status, published) = call(
            &self.app,
            &format!("{POLICIES}/{policy_id}/revisions/{next}/publish"),
            &self.operator,
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": format!("{req}-publish"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{published}");
        next
    }

    async fn set_effective_from(&self, policy_id: &str, revision: i32, date: NaiveDate) {
        sqlx::query(
            "UPDATE program_policy_publications
             SET effective_from = $4
             WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3",
        )
        .bind(&self.workspace)
        .bind(policy_id.parse::<i64>().unwrap())
        .bind(revision)
        .bind(date)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn issue_round(&self, policy_id: &str, req: &str, members: &[&str]) -> Value {
        let (status, round) = call(
            &self.app,
            &format!("{POLICIES}/{policy_id}/distribution/rounds"),
            &self.operator,
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": req,
                "trigger": "initial",
                "memberIds": members,
                "dueDays": 14,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{round}");
        round
    }

    async fn acknowledge(&self, cookie: &str, member_id: &str, assignment_id: &str, req: &str) {
        let (status, detail) =
            call(&self.app, &format!("{MINE}/{assignment_id}"), cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        let digest = detail["policy"]["revisionDigest"]
            .as_str()
            .unwrap()
            .to_owned();
        let (status, acked) = call(
            &self.app,
            &format!("{MINE}/{assignment_id}/acknowledge"),
            cookie,
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": member_id,
                "requestId": req,
                "revisionDigest": digest,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{acked}");
    }

    /// A policy in English and Turkish, approved while the English text was marked as possibly out of
    /// date, in force and acknowledged in Turkish by `p1` but not by `p2`: its ID and its file in a
    /// package. `one_text` is an assignment of `p1` to a policy with one text.
    async fn bilingual_policy(&self, cookie: &str, one_text: &str) -> (String, String) {
        let actor = |request: &str, body: Value| {
            let mut body = body;
            body["workspaceId"] = json!(self.workspace);
            body["memberId"] = json!("operator");
            body["requestId"] = json!(request);
            body
        };
        let turkish = |content: &str| {
            json!({
                "firstLanguage": "en", "language": "tr", "title": "Erişim politikası",
                "content": content, "prevailingLanguage": "tr",
            })
        };
        let first = json!({
            "title": "Access policy", "content": "Check every request.",
            "secondText": turkish("Her isteği kontrol edin."),
        });
        let mut other = first.clone();
        other["secondText"] = turkish("Başka bir metin.");
        let post = |path: String, body: Value| async move {
            call(&self.app, &path, &self.operator, Some(body)).await
        };
        let (status, created) = post(POLICIES.to_owned(), actor("two", first.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        // A retry is answered with the same draft; the same request with another second text is refused.
        let retried = post(POLICIES.to_owned(), actor("two", first)).await;
        assert_eq!(retried.0, StatusCode::OK, "{retried:?}");
        let reused = post(POLICIES.to_owned(), actor("two", other)).await;
        assert_eq!(reused.0, StatusCode::CONFLICT, "{reused:?}");

        // Changing one text marks the other until the author says that both still match. The mark stays with its
        // text when only that text's language is named anew, and when the texts were changed by two people at once.
        let id = created["revision"]["policyId"].as_str().unwrap().to_owned();
        let revisions = format!("{POLICIES}/{id}/revisions");
        let (once, twice, always) = (
            "Her isteği kontrol edin.",
            "Her isteği iki kez kontrol edin.",
            "Her isteği her zaman iki kez kontrol edin.",
        );
        for (read_edits, (request, language, text, texts_match, outdated)) in [
            ("two-edit", "tr", once, None, Some("tr")),
            ("two-renamed", "de", once, None, Some("de")),
            ("two-apart", "tr", twice, Some(false), Some("tr")),
            ("two-match", "tr", twice, Some(true), None),
            ("two-again", "tr", always, None, Some("en")),
        ]
        .into_iter()
        .enumerate()
        {
            let mut second = turkish(text);
            second["language"] = json!(language);
            second["prevailingLanguage"] = json!(language);
            let body = json!({
                "title": "Access policy", "content": "Check every request twice.", "secondText": second,
                "expectedRevision": 1, "inPlace": true, "expectedDraftEdits": read_edits, "textsMatch": texts_match,
            });
            let (status, edited) = post(revisions.clone(), actor(request, body)).await;
            assert!(status.is_success(), "{edited}");
            assert_eq!(
                edited["revision"]["outdatedLanguage"].as_str(),
                outdated,
                "{edited}"
            );
            assert_eq!(edited["revision"]["secondText"]["language"], language);
        }
        for (step, body) in [
            (
                "review",
                json!({"decision": "approved", "reason": "Both read.", "singleOperator": true, "expectedDraftEdits": 5}),
            ),
            ("publish", json!({})),
        ] {
            let decided = post(
                format!("{revisions}/1/{step}"),
                actor(&format!("two-{step}"), body),
            )
            .await;
            assert_eq!(decided.0, StatusCode::CREATED, "{decided:?}");
        }

        // The language that was read is required for two texts, and refused where there is one text.
        let round = self.issue_round(&id, "two-round", &["p1", "p2"]).await;
        let two_texts = assignment_for(&round, "p1");
        for (assignment, language, expected) in [
            (one_text, Some("en"), StatusCode::BAD_REQUEST),
            (two_texts.as_str(), None, StatusCode::BAD_REQUEST),
            (two_texts.as_str(), Some("de"), StatusCode::BAD_REQUEST),
            (two_texts.as_str(), Some("tr"), StatusCode::CREATED),
            (two_texts.as_str(), Some("tr"), StatusCode::OK),
            (two_texts.as_str(), Some("en"), StatusCode::CONFLICT),
        ] {
            let path = format!("{MINE}/{assignment}");
            let (_, detail) = call(&self.app, &path, cookie, None).await;
            let mut body = json!({
                "workspaceId": self.workspace, "memberId": "p1", "requestId": "two-ack",
                "revisionDigest": detail["policy"]["revisionDigest"],
            });
            if let Some(language) = language {
                body["readLanguage"] = json!(language);
            }
            let result = call(
                &self.app,
                &format!("{path}/acknowledge"),
                cookie,
                Some(body),
            )
            .await;
            assert_eq!(result.0, expected, "{language:?}: {result:?}");
        }
        let file = format!("policies/{id}/r1/policy.md");
        (id, file)
    }

    async fn create_and_release(&self, body: Value) -> Value {
        let (status, created) = call(&self.app, ENGAGEMENTS, &self.operator, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        release(&self.app, &self.operator, &created).await
    }
}

fn assignment_for(round: &Value, member_id: &str) -> String {
    round["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["memberId"] == member_id)
        .unwrap()["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn frozen_policy_version_and_roster_stay_immutable_after_new_revision_and_new_acks() {
    let f = PolicyFixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let v1_eff = today - Days::new(60);
    let v2_eff = today - Days::new(30);
    let period_until = today + Days::new(7);

    let p1_cookie = f.participant("p1", "Alice Acknowledger").await;
    let p2_cookie = f.participant("p2", "Bob Pending").await;

    let policy_id = f
        .publish_v1(
            "freeze-v1",
            "Change Management Policy",
            "Version 1 approved policy text.",
        )
        .await;
    f.set_effective_from(&policy_id, 1, v1_eff).await;
    f.publish_next_material(
        &policy_id,
        1,
        "freeze-v2",
        "Change Management Policy",
        "Version 2 approved policy text.",
    )
    .await;
    f.set_effective_from(&policy_id, 2, v2_eff).await;

    let round_v2 = f.issue_round(&policy_id, "round-v2", &["p1", "p2"]).await;
    let p1_aid = assignment_for(&round_v2, "p1");
    let p2_aid = assignment_for(&round_v2, "p2");
    f.acknowledge(&p1_cookie, "p1", &p1_aid, "ack-p1-v2").await;

    let engagement = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-freeze",
            "title": "Policy immutability audit",
            "reviewerMemberId": "auditor",
            "periodFrom": v1_eff.format("%Y-%m-%d").to_string(),
            "periodUntil": period_until.format("%Y-%m-%d").to_string(),
            "accessStartsOn": v1_eff.format("%Y-%m-%d").to_string(),
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyVersionSelections": [
                {"policyId": policy_id, "revision": 1},
                {"policyId": policy_id, "revision": 2},
            ],
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 2, "asOfOn": today_str},
            ],
        }))
        .await;
    let eng_id = engagement["id"].as_str().unwrap().to_owned();

    // Capture frozen policy v2 & frozen roster BEFORE subsequent mutations.
    let (status, detail_before) =
        call(&f.app, &format!("{ENGAGEMENTS}/{eng_id}"), &f.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{detail_before}");
    assert_eq!(detail_before["policies"].as_array().unwrap().len(), 2);
    let roster_id = detail_before["policyRosters"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, v2_before) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policies/{policy_id}/revisions/2"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v2_before}");
    assert_eq!(
        v2_before["policy"]["content"],
        "Version 2 approved policy text."
    );
    assert_eq!(v2_before["policy"]["frozen"], true);
    assert_eq!(v2_before["policy"]["approval"]["decision"], "approved");
    let v2_digest = v2_before["policy"]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, roster_before) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_before}");
    assert_eq!(roster_before["roster"]["counts"]["acknowledged"], 1);
    assert_eq!(roster_before["roster"]["counts"]["pending"], 1);
    assert_eq!(roster_before["roster"]["counts"]["requiredTotal"], 2);
    let roster_digest = roster_before["roster"]["rosterDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, csv_before) = get_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}/export?format=csv"),
        &f.auditor,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, json_before) = get_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}/export?format=json"),
        &f.auditor,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Now mutate live state AFTER selection: p2 acknowledges v2, and operator publishes v3.
    f.acknowledge(&p2_cookie, "p2", &p2_aid, "ack-p2-after-freeze")
        .await;
    f.publish_next_material(
        &policy_id,
        2,
        "freeze-v3",
        "Change Management Policy",
        "Version 3 post-selection policy text.",
    )
    .await;

    // Live operator roster reflects p2's post-selection acknowledgement (2 of 2).
    let (status, live_roster) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/2/roster?asOf={today_str}"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{live_roster}");
    assert_eq!(live_roster["counts"]["acknowledged"], 2);
    assert_eq!(live_roster["counts"]["pending"], 0);

    // Reviewer still reads the exact frozen v2 text, digest, approval, and frozen 1-of-2 roster.
    let (status, v2_after) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policies/{policy_id}/revisions/2"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v2_after}");
    assert_eq!(
        v2_after["policy"]["content"],
        "Version 2 approved policy text."
    );
    assert_eq!(v2_after["policy"]["revisionDigest"], v2_digest);
    assert_eq!(
        v2_after["policy"]["approval"],
        v2_before["policy"]["approval"]
    );
    assert!(v2_after["policy"]["supersededOn"].is_null());

    let (status, roster_after) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{roster_after}");
    assert_eq!(roster_after["roster"]["rosterDigest"], roster_digest);
    assert_eq!(
        roster_after["roster"]["counts"],
        roster_before["roster"]["counts"]
    );
    assert_eq!(
        roster_after["roster"]["rows"],
        roster_before["roster"]["rows"]
    );

    let (status, csv_after) = get_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}/export?format=csv"),
        &f.auditor,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(csv_after, csv_before);

    let (status, json_after) = get_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}/export?format=json"),
        &f.auditor,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_after, json_before);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operating_period_engagement_covers_every_version_in_force_and_refuses_drafts() {
    let f = PolicyFixture::new().await;

    // Policy A: v1 effective 2025-11-01 (before period, superseded mid-period on 2026-03-01),
    // v2 effective 2026-03-01 (in force during period), and v3 draft (unpublished).
    let policy_a = f
        .publish_v1("op-a1", "Encryption Policy", "Version 1 TLS 1.2 policy.")
        .await;
    f.set_effective_from(&policy_a, 1, NaiveDate::from_ymd_opt(2025, 11, 1).unwrap())
        .await;
    f.publish_next_material(
        &policy_a,
        1,
        "op-a2",
        "Encryption Policy",
        "Version 2 TLS 1.3 policy.",
    )
    .await;
    f.set_effective_from(&policy_a, 2, NaiveDate::from_ymd_opt(2026, 3, 1).unwrap())
        .await;
    let (status, draft_v3) = call(
        &f.app,
        &format!("{POLICIES}/{policy_a}/revisions"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "op-a3-draft",
            "expectedRevision": 2,
            "title": "Encryption Policy",
            "content": "Version 3 unapproved draft text.",
            "changeClass": "material",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft_v3}");

    // Policy B: approved v1 that was NEVER published.
    let (status, created_b) = call(
        &f.app,
        POLICIES,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "op-b-create",
            "title": "Unpublished Policy",
            "content": "Approved but never published.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_b}");
    let policy_b = created_b["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, reviewed_b) = call(
        &f.app,
        &format!("{POLICIES}/{policy_b}/revisions/1/review"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "op-b-review",
            "decision": "approved",
            "reason": "Approved but not yet effective.",
            "singleOperator": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed_b}");

    let base_eng = |req: &str| {
        json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req,
            "title": "H1 2026 SOC 2 Type 2",
            "assuranceType": "soc2_type2",
            "reviewerMemberId": "auditor",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-07-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
        })
    };

    // Refuses draft v3 version selection.
    let mut bad_draft_ver = base_eng("refuse-draft-ver");
    bad_draft_ver["policyVersionSelections"] = json!([{"policyId": policy_a, "revision": 3}]);
    assert_refused(
        call(&f.app, ENGAGEMENTS, &f.operator, Some(bad_draft_ver)).await,
        &[json!({"kind": "policy_version", "policyId": policy_a, "revision": 3})],
    );

    // Refuses draft v3 roster selection.
    let mut bad_draft_roster = base_eng("refuse-draft-roster");
    bad_draft_roster["policyRosterSelections"] =
        json!([{"policyId": policy_a, "revision": 3, "asOfOn": "2026-04-01"}]);
    assert_refused(
        call(&f.app, ENGAGEMENTS, &f.operator, Some(bad_draft_roster)).await,
        &[json!({
            "kind": "policy_roster",
            "policyId": policy_a,
            "revision": 3,
            "asOfOn": "2026-04-01",
        })],
    );

    // Refuses approved-but-unpublished Policy B v1.
    let mut bad_unpub = base_eng("refuse-unpub");
    bad_unpub["policyVersionSelections"] = json!([{"policyId": policy_b, "revision": 1}]);
    assert_refused(
        call(&f.app, ENGAGEMENTS, &f.operator, Some(bad_unpub)).await,
        &[json!({"kind": "policy_version", "policyId": policy_b, "revision": 1})],
    );

    // Refuses roster asOfOn earlier than v2's effective_from (2026-03-01).
    let mut bad_before_eff = base_eng("refuse-before-eff");
    bad_before_eff["policyRosterSelections"] =
        json!([{"policyId": policy_a, "revision": 2, "asOfOn": "2026-02-15"}]);
    assert_refused(
        call(&f.app, ENGAGEMENTS, &f.operator, Some(bad_before_eff)).await,
        &[json!({
            "kind": "policy_roster",
            "policyId": policy_a,
            "revision": 2,
            "asOfOn": "2026-02-15",
        })],
    );

    // Refuses roster asOfOn outside the engagement operating period.
    let mut bad_outside = base_eng("refuse-outside-period");
    bad_outside["policyRosterSelections"] =
        json!([{"policyId": policy_a, "revision": 1, "asOfOn": "2026-08-01"}]);
    assert_refused(
        call(&f.app, ENGAGEMENTS, &f.operator, Some(bad_outside)).await,
        &[json!({
            "kind": "policy_roster",
            "policyId": policy_a,
            "revision": 1,
            "asOfOn": "2026-08-01",
        })],
    );

    // The preview of a policy names the versions the engagement takes, not only the latest one.
    let (status, preview) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/period-preview"),
        &f.operator,
        Some(json!({
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-07-01",
            "records": [{"kind": "policy", "policyId": policy_a}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(
        preview["records"][0]["policyRevisions"],
        json!([1, 2]),
        "{preview}"
    );

    // Valid Type 2 operating-period engagement pins BOTH v1 (started before period, superseded mid-period)
    // and v2 (took effect mid-period).
    let mut good = base_eng("valid-type2");
    good["policyVersionSelections"] = json!([
        {"policyId": policy_a, "revision": 1},
        {"policyId": policy_a, "revision": 2},
    ]);
    let engagement = f.create_and_release(good).await;
    let eng_id = engagement["id"].as_str().unwrap().to_owned();

    let (status, detail) = call(&f.app, &format!("{ENGAGEMENTS}/{eng_id}"), &f.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let policies = detail["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 2, "{detail}");
    assert_eq!(policies[0]["revision"], 1);
    assert_eq!(policies[0]["effectiveFrom"], "2025-11-01");
    assert_eq!(policies[0]["supersededOn"], "2026-03-01");
    assert_eq!(policies[1]["revision"], 2);
    assert_eq!(policies[1]["effectiveFrom"], "2026-03-01");
    assert!(policies[1]["supersededOn"].is_null());

    // Adding a dated roster post-creation via /evidence succeeds; adding draft v3 is refused.
    let (status, added) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "policyRosterSelections": [
                {"policyId": policy_a, "revision": 2, "asOfOn": "2026-03-15"},
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");

    assert_refused(
        call(
            &f.app,
            &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
            &f.operator,
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "policyVersionSelections": [
                    {"policyId": policy_a, "revision": 3},
                ],
            })),
        )
        .await,
        &[json!({"kind": "policy_version", "policyId": policy_a, "revision": 3})],
    );

    // Policy C: v1 effective 2025-01-01, superseded on 2025-12-01 by v2 (never in force in H1 2026).
    let policy_c = f
        .publish_v1("op-c1", "Legacy Access Policy", "Superseded in 2025.")
        .await;
    f.set_effective_from(&policy_c, 1, NaiveDate::from_ymd_opt(2025, 1, 1).unwrap())
        .await;
    f.publish_next_material(
        &policy_c,
        1,
        "op-c2",
        "Legacy Access Policy",
        "Active from December 2025.",
    )
    .await;
    f.set_effective_from(&policy_c, 2, NaiveDate::from_ymd_opt(2025, 12, 1).unwrap())
        .await;

    // Policy D: v1 effective 2025-01-01, retired on 2025-12-01 (never in force in H1 2026).
    let policy_d = f
        .publish_v1("op-d1", "Retired Policy", "Retired in 2025.")
        .await;
    f.set_effective_from(&policy_d, 1, NaiveDate::from_ymd_opt(2025, 1, 1).unwrap())
        .await;
    sqlx::query(
        "UPDATE program_policies
         SET retired_at = '2025-12-01T12:00:00Z'::timestamptz,
             retired_by_member_id = 'operator',
             retirement_request_id = 'op-d1-retire'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(policy_d.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();

    // Refuses out-of-period published policyVersionSelections (Policy C v1 superseded in 2025).
    let mut bad_oop_ver = base_eng("refuse-oop-ver");
    bad_oop_ver["policyVersionSelections"] = json!([{"policyId": policy_c, "revision": 1}]);
    assert_refused(
        call(&f.app, ENGAGEMENTS, &f.operator, Some(bad_oop_ver)).await,
        &[json!({"kind": "policy_version", "policyId": policy_c, "revision": 1})],
    );

    // Refuses superseded and retired revisions for policyRosterSelections on BOTH creation and /evidence
    // (including mid-period superseded Policy A v1 queried after its 2026-03-01 supersession).
    for (req, pid, rev, as_of) in [
        ("refuse-sup-c1", &policy_c, 1, "2026-03-15"),
        ("refuse-sup-a1", &policy_a, 1, "2026-03-15"),
        ("refuse-ret-d1", &policy_d, 1, "2026-03-15"),
    ] {
        let mut bad_create = base_eng(req);
        bad_create["policyRosterSelections"] =
            json!([{"policyId": pid, "revision": rev, "asOfOn": as_of}]);
        assert_refused(
            call(&f.app, ENGAGEMENTS, &f.operator, Some(bad_create)).await,
            &[json!({
                "kind": "policy_roster",
                "policyId": pid,
                "revision": rev,
                "asOfOn": as_of,
            })],
        );
        assert_refused(
            call(
                &f.app,
                &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
                &f.operator,
                Some(json!({
                    "workspaceId": f.workspace,
                    "memberId": "operator",
                    "policyRosterSelections": [
                        {"policyId": pid, "revision": rev, "asOfOn": as_of},
                    ],
                })),
            )
            .await,
            &[json!({
                "kind": "policy_roster",
                "policyId": pid,
                "revision": rev,
                "asOfOn": as_of,
            })],
        );
    }

    // Type 1 (soc2_type1) point-in-time engagement on 2026-03-15:
    // refuses superseded Policy C v1 (at both 2026-03-15 and prior date 2025-06-01),
    // and accepts in-force Policy A v2 for both policyVersionSelections and policyRosterSelections.
    let base_type1 = |req: &str| {
        json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req,
            "title": "SOC 2 Type 1 Point-in-Time",
            "assuranceType": "soc2_type1",
            "reviewerMemberId": "auditor",
            "asOfOn": "2026-03-15",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
        })
    };
    for (req, as_of) in [
        ("t1-refuse-sup-now", "2026-03-15"),
        ("t1-refuse-sup-past", "2025-06-01"),
    ] {
        let mut bad_t1 = base_type1(req);
        bad_t1["policyRosterSelections"] =
            json!([{"policyId": policy_c, "revision": 1, "asOfOn": as_of}]);
        assert_refused(
            call(&f.app, ENGAGEMENTS, &f.operator, Some(bad_t1)).await,
            &[json!({
                "kind": "policy_roster",
                "policyId": policy_c,
                "revision": 1,
                "asOfOn": as_of,
            })],
        );
    }

    let mut good_t1 = base_type1("valid-type1");
    good_t1["policyVersionSelections"] = json!([{"policyId": policy_a, "revision": 2}]);
    good_t1["policyRosterSelections"] =
        json!([{"policyId": policy_a, "revision": 2, "asOfOn": "2026-03-15"}]);
    let t1_eng = f.create_and_release(good_t1).await;
    let t1_id = t1_eng["id"].as_str().unwrap().to_owned();
    let (status, t1_detail) =
        call(&f.app, &format!("{ENGAGEMENTS}/{t1_id}"), &f.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{t1_detail}");
    assert_eq!(t1_detail["policies"].as_array().unwrap().len(), 1);
    assert_eq!(t1_detail["policies"][0]["revision"], 2);
    assert_eq!(t1_detail["policyRosters"].as_array().unwrap().len(), 1);
    assert_eq!(t1_detail["policyRosters"][0]["revision"], 2);

    // Type 1 /evidence also refuses superseded Policy C v1.
    for as_of in ["2026-03-15", "2025-06-01"] {
        assert_refused(
            call(
                &f.app,
                &format!("{ENGAGEMENTS}/{t1_id}/evidence"),
                &f.operator,
                Some(json!({
                    "workspaceId": f.workspace,
                    "memberId": "operator",
                    "policyRosterSelections": [
                        {"policyId": policy_c, "revision": 1, "asOfOn": as_of},
                    ],
                })),
            )
            .await,
            &[json!({
                "kind": "policy_roster",
                "policyId": policy_c,
                "revision": 1,
                "asOfOn": as_of,
            })],
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_unselected_policy_and_roster_return_403_no_content_and_cross_workspace_404() {
    let f = PolicyFixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let period_from = (today - Days::new(10)).format("%Y-%m-%d").to_string();
    let period_until = (today + Days::new(10)).format("%Y-%m-%d").to_string();

    let selected_id = f
        .publish_v1(
            "sec-sel",
            "Public Audit Policy",
            "Visible selected policy content.",
        )
        .await;
    let secret_id = f
        .publish_v1(
            "sec-unselected",
            "Top Secret Compensation Policy",
            "CONFIDENTIAL_SECRET_BODY_DO_NOT_LEAK",
        )
        .await;

    let eng1 = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-sec-1",
            "title": "Scoped audit engagement",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyVersionSelections": [{"policyId": selected_id, "revision": 1}],
            "policyRosterSelections": [{"policyId": selected_id, "revision": 1, "asOfOn": today_str}],
        }))
        .await;
    let eng1_id = eng1["id"].as_str().unwrap().to_owned();

    // Second engagement holds a separate roster that eng1 does NOT select.
    let eng2 = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-sec-2",
            "title": "Separate engagement",
            "reviewerMemberId": "outsider",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyRosterSelections": [{"policyId": secret_id, "revision": 1, "asOfOn": today_str}],
        }))
        .await;
    let eng2_id = eng2["id"].as_str().unwrap().to_owned();

    let (_, d1) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng1_id}"),
        &f.auditor,
        None,
    )
    .await;
    let selected_roster_id = d1["policyRosters"][0]["id"].as_str().unwrap().to_owned();
    let (_, d2) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng2_id}"),
        &f.outsider,
        None,
    )
    .await;
    let unselected_roster_id = d2["policyRosters"][0]["id"].as_str().unwrap().to_owned();

    // 1. Authorized reviewer requesting an unselected policy in same workspace gets 403 with zero content.
    let (status, raw_bytes) = get_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng1_id}/policies/{secret_id}/revisions/1"),
        &f.auditor,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let raw_text = String::from_utf8(raw_bytes).unwrap();
    assert!(
        !raw_text.contains("Top Secret Compensation Policy"),
        "{raw_text}"
    );
    assert!(
        !raw_text.contains("CONFIDENTIAL_SECRET_BODY_DO_NOT_LEAK"),
        "{raw_text}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&raw_text).unwrap(),
        json!({"error": "policy_access_denied"})
    );

    // 2. Nonexistent / cross-workspace policy ID returns 403 policy_access_denied cleanly (no 500 FK error).
    let (status, ghost_body) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng1_id}/policies/999999999/revisions/1"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{ghost_body}");
    assert_eq!(ghost_body, json!({"error": "policy_access_denied"}));

    // 3. Unselected roster (both from another engagement and nonexistent) returns 403 with zero content.
    for path in [
        format!("{ENGAGEMENTS}/{eng1_id}/policy-rosters/{unselected_roster_id}"),
        format!("{ENGAGEMENTS}/{eng1_id}/policy-rosters/{unselected_roster_id}/export?format=csv"),
        format!("{ENGAGEMENTS}/{eng1_id}/policy-rosters/999999999"),
    ] {
        let (status, bytes) = get_raw(&f.app, &path, &f.auditor).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "path={path}");
        let body_text = String::from_utf8(bytes).unwrap();
        assert!(
            !body_text.contains("Top Secret Compensation Policy"),
            "{body_text}"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&body_text).unwrap(),
            json!({"error": "policy_access_denied"})
        );
    }

    // Verify audit_policy_access_denied events were recorded (including NULL policy_id for nonexistent target).
    let denied_events: Vec<(Option<i64>, Option<i32>)> = sqlx::query_as(
        "SELECT policy_id, policy_revision
         FROM access_events
         WHERE workspace_id = $1
           AND audit_engagement_id = $2
           AND kind = 'audit_policy_access_denied'
         ORDER BY id",
    )
    .bind(&f.workspace)
    .bind(&eng1_id)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(denied_events.len(), 5, "{denied_events:?}");
    assert_eq!(
        denied_events[0],
        (Some(secret_id.parse::<i64>().unwrap()), Some(1))
    );
    assert_eq!(denied_events[1], (None, None));

    // 4. Reviewer calling operator timeline/roster endpoints directly receives 403 role_not_allowed.
    let role_denied = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    assert_eq!(
        call(
            &f.app,
            &format!("{POLICIES}/{selected_id}/timeline"),
            &f.auditor,
            None
        )
        .await,
        role_denied
    );
    assert_eq!(
        call(
            &f.app,
            &format!("{POLICIES}/{selected_id}/revisions/1/roster"),
            &f.auditor,
            None,
        )
        .await,
        role_denied
    );

    // 5. Cross-workspace operator/reviewer & non-member outsider get 404 byte-identical to missing engagement.
    let missing = call(
        &f.app,
        &format!("{ENGAGEMENTS}/missing-engagement/policies/{selected_id}/revisions/1"),
        &f.foreign_operator,
        None,
    )
    .await;
    assert_eq!(
        missing,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );

    for cookie in [&f.foreign_operator, &f.foreign_reviewer, &f.outsider] {
        for path in [
            format!("{ENGAGEMENTS}/{eng1_id}/policies/{selected_id}/revisions/1"),
            format!("{ENGAGEMENTS}/{eng1_id}/policy-rosters/{selected_roster_id}"),
            format!(
                "{ENGAGEMENTS}/{eng1_id}/policy-rosters/{selected_roster_id}/export?format=json"
            ),
        ] {
            assert_eq!(
                call(&f.app, &path, cookie, None).await,
                missing,
                "path={path}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn handoff_export_includes_policy_docs_and_roster_csv_json_and_verifies_offline() {
    let f = PolicyFixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let period_from = (today - Days::new(10)).format("%Y-%m-%d").to_string();
    let period_until = (today + Days::new(10)).format("%Y-%m-%d").to_string();

    let p1_cookie = f.participant("p1", "Maya Acknowledged").await;
    let _ = f.participant("p2", "Omar Pending").await;

    // The policy shows a picture kept with it, which the package holds beside the text.
    let picture: &[u8] = b"\x89PNG picture";
    let picture_digest = hex_lower(Sha256::digest(picture));
    sqlx::query("INSERT INTO policy_pictures (workspace_id, digest, media_type, bytes) VALUES ($1, $2, 'image/png', $3)")
        .bind(&f.workspace)
        .bind(&picture_digest)
        .bind(picture)
        .execute(&f.pool)
        .await
        .unwrap();
    let policy_text = format!(
        "Critical vulnerabilities are remediated within SLA.\n\n![Flow](picture:{picture_digest}/60x20)"
    );
    let policy_id = f
        .publish_v1("ho-pol", "Vulnerability Management Policy", &policy_text)
        .await;
    let round = f.issue_round(&policy_id, "ho-round", &["p1", "p2"]).await;
    let p1_aid = assignment_for(&round, "p1");
    let (bilingual_id, bilingual_file) = f.bilingual_policy(&p1_cookie, &p1_aid).await;
    f.acknowledge(&p1_cookie, "p1", &p1_aid, "ho-ack-p1").await;
    // Exempt in the window, and exempt until before it.
    for (days_ago, last_day) in [(5, today + Days::new(30)), (60, today - Days::new(20))] {
        sqlx::query(
            "WITH person AS (
                 INSERT INTO policy_directory_people (workspace_id, display_name)
                 VALUES ($1, 'Exempt Person ' || $3::int) RETURNING id
             ), proposed AS (
                 INSERT INTO policy_exceptions (workspace_id, policy_id, policy_revision, person_id, reason,
                     expires_on, proposed_at, proposed_by_member_id, request_id)
                 SELECT $1, $2::bigint, 1, id, 'Private reason', $4,
                        now() - make_interval(days => $3), 'operator', 'exempt-' || $3
                 FROM person RETURNING id
             )
             INSERT INTO policy_exception_decisions (workspace_id, exception_id, decision, reason, decided_at,
                 decided_by_member_id, request_id)
             SELECT $1, id, 'approved', 'Private rationale', now() - make_interval(days => $3), 'approver',
                    'decide-' || $3
             FROM proposed",
        )
        .bind(&f.workspace)
        .bind(&policy_id)
        .bind(days_ago)
        .bind(last_day)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    let eng = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-ho",
            "title": "Signed handoff policy audit",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyVersionSelections": [
                {"policyId": policy_id, "revision": 1},
                {"policyId": bilingual_id, "revision": 1},
            ],
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 1, "asOfOn": today_str},
                {"policyId": bilingual_id, "revision": 1, "asOfOn": today_str},
            ],
        }))
        .await;
    let eng_id = eng["id"].as_str().unwrap().to_owned();

    let (status, digest_header, zip_bytes) = post_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/export"),
        &f.auditor,
        json!({"workspaceId": f.workspace, "memberId": "auditor"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(digest_header.is_some());

    let (status, history) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/exports"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let fingerprint = history["signingFingerprint"].as_str().unwrap().to_owned();

    // 1. Offline verifier passes on untouched ZIP with exact origin fingerprint.
    let report = verify(&mut Cursor::new(&zip_bytes), Some(&fingerprint));
    assert!(report.passed(), "{}", report.render());
    assert!(report.origin_checked);

    let archive_files = files(&zip_bytes);
    let read_entry = |target: &str| -> Vec<u8> {
        archive_files
            .iter()
            .find(|(name, _)| name == target)
            .unwrap_or_else(|| panic!("missing archive entry {target}"))
            .1
            .clone()
    };

    // 2. Inspect manifest.json: policyRosters section is "included" and all 3 artifact files are hashed.
    let manifest_json: Value = serde_json::from_slice(&read_entry(MANIFEST_FILE)).unwrap();
    let policy_rosters_section = manifest_json["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "policyRosters")
        .expect("policyRosters section missing from manifest");
    assert_eq!(policy_rosters_section["status"], "included");

    let policy_file = format!("policies/{policy_id}/r1/policy.md");
    let roster_csv_file = format!("policy-rosters/{policy_id}/r1/{today_str}/round-1/roster.csv");
    let roster_json_file = format!("policy-rosters/{policy_id}/r1/{today_str}/round-1/roster.json");

    let manifest_files = manifest_json["files"].as_array().unwrap();
    for expected_path in [&policy_file, &roster_csv_file, &roster_json_file] {
        let entry = manifest_files
            .iter()
            .find(|item| item["path"] == *expected_path)
            .unwrap_or_else(|| panic!("{expected_path} missing from manifest.files"));
        let actual_bytes = read_entry(expected_path);
        assert_eq!(entry["size"].as_u64().unwrap(), actual_bytes.len() as u64);
        let actual_sha = hex_lower(Sha256::digest(&actual_bytes));
        assert_eq!(entry["sha256"], actual_sha);
    }

    // 3. Inspect handoff.json policies & policyRosters metadata and embedded artifact contents.
    let handoff_json: Value = serde_json::from_slice(&read_entry(HANDOFF_FILE)).unwrap();
    // Every package says the audit opinion stays with the independent auditor.
    let notice = handoff_json["opinionNotice"].as_str().unwrap();
    assert!(notice.contains("belongs to the independent auditor or certification body"));
    let of = |list: &str, id: &str| -> Value {
        let found = handoff_json[list].as_array().unwrap().iter();
        found
            .clone()
            .find(|item| item["policyId"] == id)
            .unwrap()
            .clone()
    };
    let hp = &of("policies", &policy_id);
    assert_eq!(hp["policyId"], policy_id);
    assert_eq!(hp["revision"], 1);
    assert_eq!(hp["content"], policy_text);
    assert_eq!(hp["file"], policy_file);
    assert_eq!(hp["approval"]["decision"], "approved");
    let rev_digest = hp["revisionDigest"].as_str().unwrap();

    let hr = &of("policyRosters", &policy_id);
    assert_eq!(hr["policyId"], policy_id);
    assert_eq!(hr["revision"], 1);
    assert_eq!(hr["asOfOn"], today_str);
    assert_eq!(hr["revisionDigest"], rev_digest);
    assert_eq!(hr["csvFile"], roster_csv_file);
    assert_eq!(hr["jsonFile"], roster_json_file);
    assert_eq!(hr["counts"]["acknowledged"], 1);
    assert_eq!(hr["counts"]["pending"], 1);
    assert_eq!(hr["counts"]["requiredTotal"], 2);
    let roster_digest = hr["rosterDigest"].as_str().unwrap();

    let policy_md = String::from_utf8(read_entry(&policy_file)).unwrap();
    assert!(policy_md.contains("Vulnerability Management Policy"));
    assert!(policy_md.contains(rev_digest));
    assert!(policy_md.contains("Critical vulnerabilities are remediated within SLA."));
    assert!(policy_md.contains(&format!("![Flow](pictures/{picture_digest}.png)")));
    let picture_file = format!("policies/{policy_id}/r1/pictures/{picture_digest}.png");
    assert_eq!(read_entry(&picture_file), picture);
    // The package and the page name the exception of the window, and neither names the older one.
    assert_eq!(hp["exceptionCount"], 1, "{hp}");
    assert_eq!(hp["exceptions"][0]["exempt"], "Exempt Person 5", "{hp}");
    assert!(
        policy_md.contains("Exempt Person 5 (person)"),
        "{policy_md}"
    );
    assert!(!policy_md.contains("Exempt Person 60"), "{policy_md}");
    let policy_of =
        |engagement: &str| format!("{ENGAGEMENTS}/{engagement}/policies/{policy_id}/revisions/1");
    let (_, shown) = call(&f.app, &policy_of(&eng_id), &f.auditor, None).await;
    assert_eq!(shown["policy"]["exceptions"], hp["exceptions"], "{shown}");

    // An engagement that shares redacted copies only says that there is one, not who or why.
    let restricted = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-ho-restricted",
            "title": "Redacted copies only",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyVersionSelections": [{"policyId": policy_id, "revision": 1}],
            "restrictedExportClasses": ["check_receipts"],
        }))
        .await;
    let restricted_id = restricted["id"].as_str().unwrap();
    let (status, shown) = call(&f.app, &policy_of(restricted_id), &f.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    let exceptions = &shown["policy"]["exceptions"];
    assert_eq!(exceptions.as_array().unwrap().len(), 1, "{shown}");
    for secret in ["Exempt Person", "Private"] {
        assert!(!exceptions.to_string().contains(secret), "{shown}");
    }

    // Its retirement ends an exception: inside the window on that day, before it the audit has none.
    for (days_ago, shown_count) in [(2, 1), (3650, 0)] {
        let retired_on: NaiveDate = sqlx::query_scalar(
            "UPDATE program_policies SET retired_at = now() - make_interval(days => $3),
                    retired_by_member_id = 'operator', retirement_request_id = 'ho-retire'
             WHERE workspace_id = $1 AND id = $2::bigint
             RETURNING (retired_at AT TIME ZONE 'UTC')::date",
        )
        .bind(&f.workspace)
        .bind(&policy_id)
        .bind(days_ago)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        let (status, shown) = call(&f.app, &policy_of(&eng_id), &f.auditor, None).await;
        assert_eq!(status, StatusCode::OK, "{shown}");
        let exceptions = shown["policy"]["exceptions"].as_array().unwrap();
        assert_eq!(exceptions.len(), shown_count, "{shown}");
        for exception in exceptions {
            assert_eq!(exception["inForceUntil"], json!(retired_on), "{shown}");
        }
    }
    sqlx::query(
        "UPDATE program_policies SET retired_at = NULL, retired_by_member_id = NULL, retirement_request_id = NULL
         WHERE workspace_id = $1 AND id = $2::bigint",
    )
    .bind(&f.workspace)
    .bind(&policy_id)
    .execute(&f.pool)
    .await
    .unwrap();

    let roster_json_artifact: Value =
        serde_json::from_slice(&read_entry(&roster_json_file)).unwrap();
    assert_eq!(roster_json_artifact["rosterDigest"], roster_digest);
    assert_eq!(roster_json_artifact["counts"], hr["counts"]);
    assert_eq!(roster_json_artifact["rows"].as_array().unwrap().len(), 2);

    let roster_csv_artifact = String::from_utf8(read_entry(&roster_csv_file)).unwrap();
    assert!(roster_csv_artifact.contains(roster_digest));
    assert!(roster_csv_artifact.contains(rev_digest));
    assert!(roster_csv_artifact.contains("Maya Acknowledged"));
    assert!(roster_csv_artifact.contains("Omar Pending"));
    // An acknowledgement of a policy with one text says nothing about a language.
    assert!(!roster_csv_artifact.contains("language"));
    assert!(hr["rows"][0].get("acknowledgedLanguage").is_none(), "{hr}");

    // A policy in two languages is packed whole, and each acknowledgement names the text that was read.
    let two = of("policies", &bilingual_id);
    assert_eq!(two["secondText"]["prevailingLanguage"], "tr", "{two}");
    let two_md = String::from_utf8(read_entry(&bilingual_file)).unwrap();
    assert!(two_md.contains("The Turkish text prevails."), "{two_md}");
    // Only a text approved while it was marked carries the note.
    assert_eq!(two["outdatedLanguage"], "en", "{two}");
    let note = "- Note at approval: the English text was marked as possibly out of date\n";
    assert!(two_md.contains(note), "{two_md}");
    assert!(hp.get("outdatedLanguage").is_none(), "{hp}");
    assert!(!policy_md.contains("Note at approval"), "{policy_md}");
    assert!(two_md.find("Her isteği").unwrap() < two_md.find("every request twice").unwrap());
    let two_roster = of("policyRosters", &bilingual_id);
    let two_csv = String::from_utf8(read_entry(two_roster["csvFile"].as_str().unwrap())).unwrap();
    assert!(two_csv.contains("acknowledged_language"), "{two_csv}");
    let two_rows: Value =
        serde_json::from_slice(&read_entry(two_roster["jsonFile"].as_str().unwrap())).unwrap();
    for row in two_rows["rows"].as_array().unwrap() {
        let expected = (row["memberId"] == "p1").then_some("tr");
        assert_eq!(row["acknowledgedLanguage"].as_str(), expected, "{row}");
    }

    // 4. Tamper detection: flipping 1 byte in policy.md, roster.csv, or roster.json fails offline
    // verification and names the exact tampered file.
    for target in [&policy_file, &roster_csv_file, &roster_json_file] {
        let mut tampered = archive_files.clone();
        let (_, content) = tampered
            .iter_mut()
            .find(|(name, _)| name == target)
            .unwrap();
        let mid = content.len() / 2;
        content[mid] ^= 1;
        let bad_zip = archive(&tampered);
        let bad_report = verify(&mut Cursor::new(&bad_zip), Some(&fingerprint));
        assert!(
            !bad_report.passed(),
            "tampered {target} unexpectedly passed"
        );
        assert!(
            bad_report
                .problems
                .iter()
                .any(|line| line.starts_with(target)),
            "tampered {target} was not named: {}",
            bad_report.render()
        );
    }

    // 5. The evidence of a control holds its policies with their pictures too, and names each picture
    // that does not fit.
    sqlx::query(
        "INSERT INTO policy_pictures (workspace_id, digest, media_type, bytes)
         SELECT $1, encode(sha256(large.bytes), 'hex'), 'image/png', large.bytes
         FROM generate_series(1, 65) part
         CROSS JOIN LATERAL (SELECT decode(repeat(lpad(to_hex(part), 8, '0'), 131072), 'hex')) large (bytes)",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let large: Vec<String> = sqlx::query_scalar(
        "SELECT digest FROM policy_pictures WHERE workspace_id = $1 AND digest <> $2",
    )
    .bind(&f.workspace)
    .bind(&picture_digest)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    let text: String = large
        .iter()
        .map(|digest| format!("![Plan](picture:{digest}/60x20)\n\n"))
        .collect();
    let large_id = f.publish_v1("large-pol", "Site plans", &text).await;
    let control: i64 = sqlx::query_scalar(
        "WITH control AS (
             INSERT INTO program_controls
                 (workspace_id, title, objective, scope, owner_member_id, applicability, next_review_on,
                  created_by_member_id, request_id)
             VALUES ($1, 'Patching', 'Objective', 'Scope', 'operator', 'applicable', current_date + 90,
                     'operator', 'pictures')
             RETURNING id),
         linked AS (
             INSERT INTO program_policy_control_links
                 (workspace_id, policy_id, control_id, policy_revision, control_revision, linked_by_member_id, request_id)
             SELECT $1, policy, control.id, 1, 1, 'operator', 'pictures-' || policy
             FROM control, UNNEST($2::bigint[]) policy)
         SELECT id FROM control",
    )
    .bind(&f.workspace)
    .bind([&policy_id, &large_id].map(|id| id.parse::<i64>().unwrap()))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let path = format!("/api/controls/{control}/evidence-archive");
    let body = json!({"workspaceId": f.workspace, "memberId": "operator"});
    let (status, _, zip) = post_raw(&f.app, &path, &f.operator, body).await;
    assert_eq!(status, StatusCode::OK);
    let exported = files(&zip);
    let held = |target: &str| exported.iter().find(|(name, _)| name == target);
    assert_eq!(held(&picture_file).unwrap().1, picture);
    // The exceptions in force on the day it is made, or on a day of the period: the same text as in the audit.
    let (now, past) = ("when the archive was made", "during the period");
    let archived = String::from_utf8(held(&policy_file).unwrap().1.clone()).unwrap();
    assert_eq!(archived, policy_md.replace("during the audit", now));
    let period = json!({"workspaceId": f.workspace, "memberId": "operator",
        "from": today - Days::new(40), "to": today - Days::new(30)});
    f.set_effective_from(&policy_id, 1, today - Days::new(90))
        .await;
    let (status, _, zip) = post_raw(&f.app, &path, &f.operator, period).await;
    assert_eq!(status, StatusCode::OK);
    let earlier = files(&zip);
    let earlier = |target: &str| {
        let (_, bytes) = earlier.iter().find(|(name, _)| name == target).unwrap();
        String::from_utf8(bytes.clone()).unwrap()
    };
    let text = earlier(&policy_file);
    assert!(text.contains("Exempt Person 60 (person)"), "{text}");
    assert!(!text.contains("Exempt Person 5 "), "{text}");
    let note = format!("Exceptions to it in force {past}: 1.");
    assert!(earlier("evidence.csv").contains(&note));
    let list = String::from_utf8(held("evidence.csv").unwrap().1.clone()).unwrap();
    let missing: Vec<&String> = large
        .iter()
        .filter(|digest| held(&format!("policies/{large_id}/r1/pictures/{digest}.png")).is_none())
        .collect();
    assert!(!missing.is_empty() && missing.len() < large.len());
    for digest in &large {
        let named = list.contains(&format!("pictures/{digest}.png"));
        assert_eq!(named, missing.contains(&digest), "{list}");
    }
    let (status, summary) = call(&f.app, &path, &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["leftOut"], missing.len(), "{summary}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn frozen_roster_immutability_redaction_dedup_revoked_404_and_zero_day_refusals() {
    let f = PolicyFixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let period_from = (today - Days::new(30)).format("%Y-%m-%d").to_string();
    let period_until = (today + Days::new(30)).format("%Y-%m-%d").to_string();

    // 1. Freeze roster on v1 (supersededOn: null), publish v2, then add v1 via /evidence:
    // frozen roster JSON export AND handoff ZIP roster.json must stay byte-identical with
    // supersededOn: null and unchanged rosterDigest.
    let policy_id = f
        .publish_v1("immut-v1", "Access Control Policy", "Version 1 approved.")
        .await;
    f.set_effective_from(&policy_id, 1, today - Days::new(30))
        .await;

    let eng = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-immut",
            "title": "Immutability & Redaction Audit",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 1, "asOfOn": today_str}
            ],
        }))
        .await;
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let (_, detail) = call(&f.app, &format!("{ENGAGEMENTS}/{eng_id}"), &f.auditor, None).await;
    let roster_id = detail["policyRosters"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, json_before) = get_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}/export?format=json"),
        &f.auditor,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let before_val: Value = serde_json::from_slice(&json_before).unwrap();
    assert!(before_val["supersededOn"].is_null(), "{before_val}");

    f.publish_next_material(
        &policy_id,
        1,
        "immut-v2",
        "Access Control Policy",
        "Version 2 approved.",
    )
    .await;
    let (status, added) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "policyVersionSelections": [{"policyId": policy_id, "revision": 1}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");

    let (status, json_after) = get_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}/export?format=json"),
        &f.auditor,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json_after, json_before,
        "frozen roster JSON mutated after attaching policy version"
    );

    // 2. Reviewer redaction of approval.reviewedBy.active and approval.publishedBy.active.
    let (status, rev_detail) =
        call(&f.app, &format!("{ENGAGEMENTS}/{eng_id}"), &f.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{rev_detail}");
    assert!(
        rev_detail["policies"][0]["approval"]["reviewedBy"]
            .get("active")
            .is_none(),
        "{rev_detail}"
    );
    assert!(
        rev_detail["policies"][0]["approval"]["publishedBy"]
            .get("active")
            .is_none(),
        "{rev_detail}"
    );

    let (status, rev_policy) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policies/{policy_id}/revisions/1"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_policy}");
    assert!(
        rev_policy["policy"]["approval"]["reviewedBy"]
            .get("active")
            .is_none(),
        "{rev_policy}"
    );

    let (status, op_policy) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policies/{policy_id}/revisions/1"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{op_policy}");
    assert_eq!(
        op_policy["policy"]["approval"]["reviewedBy"]["active"],
        true
    );

    // Export signed handoff ZIP and verify roster.json keeps supersededOn: null and handoff.json
    // omits internal member `active` flags.
    let (status, _, pkg_bytes) = post_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/export"),
        &f.auditor,
        json!({
            "workspaceId": f.workspace,
            "memberId": "auditor",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pkg_files = files(&pkg_bytes);
    let handoff_raw = &pkg_files
        .iter()
        .find(|(name, _)| name == HANDOFF_FILE)
        .unwrap()
        .1;
    let handoff_val: Value = serde_json::from_slice(handoff_raw).unwrap();
    assert!(
        handoff_val["policies"][0]["approval"]["reviewedBy"]
            .get("active")
            .is_none(),
        "{handoff_val}"
    );
    let zip_roster_path = handoff_val["policyRosters"][0]["jsonFile"]
        .as_str()
        .unwrap()
        .to_owned();
    let zip_roster_raw = &pkg_files
        .iter()
        .find(|(name, _)| *name == zip_roster_path)
        .unwrap()
        .1;
    assert_eq!(*zip_roster_raw, json_before);

    // 3. Post-creation /evidence refuses out-of-window and asOfOn < effective_from rosters.
    let before_eff = (today - Days::new(31)).format("%Y-%m-%d").to_string();
    let outside_window = (today + Days::new(40)).format("%Y-%m-%d").to_string();
    for bad_date in [before_eff, outside_window] {
        let (st, refused) = call(
            &f.app,
            &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
            &f.operator,
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "policyRosterSelections": [
                    {"policyId": policy_id, "revision": 1, "asOfOn": bad_date}
                ],
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "bad_date={bad_date} {refused}");
    }

    // 4. Malformed path params return 400 even for a missing engagement ID.
    for bad_path in [
        format!("{ENGAGEMENTS}/missing-eng/policies/{policy_id}/revisions/0"),
        format!("{ENGAGEMENTS}/missing-eng/policies/0/revisions/1"),
        format!("{ENGAGEMENTS}/missing-eng/policy-rosters/abc"),
        format!("{ENGAGEMENTS}/missing-eng/policy-rosters/abc/export?format=json"),
    ] {
        let (st, body) = call(&f.app, &bad_path, &f.auditor, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "path={bad_path} {body}");
    }

    // 5. Deduplication between policyIds and policyVersionSelections (1 policy, 1 review item,
    // 1 policy.md in ZIP). Creating this second active engagement for `auditor` also keeps
    // `auditor`'s workspace session valid when `eng_id` is revoked below.
    let dedup_eng = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-dedup",
            "title": "Dedup Policy Audit",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyIds": [policy_id],
            "policyVersionSelections": [
                {"policyId": policy_id, "revision": 1},
                {"policyId": policy_id, "revision": 2},
            ],
        }))
        .await;
    let dedup_id = dedup_eng["id"].as_str().unwrap().to_owned();
    let (status, dedup_detail) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{dedup_id}"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dedup_detail}");
    let dedup_policies = dedup_detail["policies"].as_array().unwrap();
    assert_eq!(dedup_policies.len(), 2, "{dedup_detail}");
    assert!(dedup_policies.iter().all(|p| p["frozen"] == true));
    assert_eq!(dedup_detail["engagement"]["reviewItems"], 2);
    assert_eq!(dedup_detail["reviewSummary"]["waitingForReview"], 2);

    let (status, _, dedup_zip) = post_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{dedup_id}/export"),
        &f.auditor,
        json!({
            "workspaceId": f.workspace,
            "memberId": "auditor",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dedup_files = files(&dedup_zip);
    let r1_md_count = dedup_files
        .iter()
        .filter(|(name, _)| *name == format!("policies/{policy_id}/r1/policy.md"))
        .count();
    assert_eq!(r1_md_count, 1);

    // 6. Revoking `eng_id` returns 404 byte-identical to missing on all 3 policy/roster endpoints
    // for an active reviewer session.
    let (status, revoked) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/revoke"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    for path in [
        format!("{ENGAGEMENTS}/{eng_id}/policies/{policy_id}/revisions/1"),
        format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}"),
        format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{roster_id}/export?format=json"),
    ] {
        let (st, body) = call(&f.app, &path, &f.auditor, None).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "path={path} {body}");
        assert_eq!(body, json!({"error": "not_found"}));
    }

    // 7. Zero-day revision (effective_from == superseded_on) refused for versions & rosters.
    let zero_policy = f
        .publish_v1("zero-v1", "Zero Day Policy", "Superseded same day.")
        .await;
    f.publish_next_material(
        &zero_policy,
        1,
        "zero-v2",
        "Zero Day Policy",
        "Replacement same day.",
    )
    .await;
    let (status, zero_ver_err) = call(
        &f.app,
        ENGAGEMENTS,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-zero-ver",
            "title": "Zero Day Version Refusal",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyVersionSelections": [{"policyId": zero_policy, "revision": 1}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{zero_ver_err}");

    let (status, zero_ros_err) = call(
        &f.app,
        ENGAGEMENTS,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-zero-ros",
            "title": "Zero Day Roster Refusal",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyRosterSelections": [
                {"policyId": zero_policy, "revision": 1, "asOfOn": today_str}
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{zero_ros_err}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn multi_round_rosters_future_as_of_refusal_and_round_id_validation() {
    let f = PolicyFixture::new().await;
    let today = f.today_utc().await;
    let today_str = today.format("%Y-%m-%d").to_string();
    let yesterday_str = (today - Days::new(1)).format("%Y-%m-%d").to_string();
    let future_str = (today + Days::new(5)).format("%Y-%m-%d").to_string();
    let period_from = (today - Days::new(10)).format("%Y-%m-%d").to_string();
    let period_until = (today + Days::new(20)).format("%Y-%m-%d").to_string();

    let p1_cookie = f.participant("p1", "Nadia Initial").await;
    let _ = f.participant("p2", "Tariq Renewal").await;

    let policy_id = f
        .publish_v1(
            "mr-pol",
            "Acceptable Use Policy",
            "Employees follow acceptable use rules.",
        )
        .await;
    f.set_effective_from(&policy_id, 1, today - Days::new(10))
        .await;
    let other_policy_id = f
        .publish_v1(
            "mr-other",
            "Other Security Policy",
            "Separate policy for mismatched roundId checks.",
        )
        .await;
    f.set_effective_from(&other_policy_id, 1, today - Days::new(10))
        .await;

    // Issue Round 1 (initial) on policy_id where p1 acknowledges, then Round 2 (reissue) where
    // nobody has acknowledged yet — both issued on `today` for the same revision.
    let r1 = f.issue_round(&policy_id, "mr-r1", &["p1", "p2"]).await;
    let r1_id = r1["round"]["id"].as_str().unwrap().to_owned();
    let p1_aid = assignment_for(&r1, "p1");
    f.acknowledge(&p1_cookie, "p1", &p1_aid, "mr-ack-r1").await;

    let (status, r2) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-r2",
            "trigger": "reissue",
            "memberIds": ["p1", "p2"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r2}");
    let r2_id = r2["round"]["id"].as_str().unwrap().to_owned();

    let other_round = f
        .issue_round(&other_policy_id, "mr-other-r1", &["p1"])
        .await;
    let other_round_id = other_round["round"]["id"].as_str().unwrap().to_owned();

    // 1. Future asOfOn > TODAY_UTC inside an in-progress engagement period is refused across
    // period-preview, creation, and Add Evidence (353-9).
    let (status, preview) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/period-preview"),
        &f.operator,
        Some(json!({
            "periodFrom": period_from,
            "periodUntil": period_until,
            "records": [
                {
                    "kind": "policy_roster",
                    "policyId": policy_id,
                    "revision": 1,
                    "asOfOn": future_str,
                }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(
        preview["records"][0]["status"], "outside_period",
        "{preview}"
    );

    assert_refused(
        call(
            &f.app,
            ENGAGEMENTS,
            &f.operator,
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "requestId": "eng-future-roster",
                "title": "Future Roster Refusal",
                "reviewerMemberId": "auditor",
                "periodFrom": period_from,
                "periodUntil": period_until,
                "accessStartsOn": period_from,
                "accessEndsOn": "2999-12-31",
                "selections": [],
                "policyRosterSelections": [
                    {"policyId": policy_id, "revision": 1, "asOfOn": future_str}
                ],
            })),
        )
        .await,
        &[json!({
            "kind": "policy_roster",
            "policyId": policy_id,
            "revision": 1,
            "asOfOn": future_str,
        })],
    );

    // 2. Create engagement with Round 1 pinned on `today`.
    let eng = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-mr-single",
            "title": "Multi-round Audit",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 1, "asOfOn": today_str, "roundId": r1_id}
            ],
        }))
        .await;
    let eng_id = eng["id"].as_str().unwrap().to_owned();

    // Add Evidence refuses future asOfOn > TODAY_UTC as well.
    assert_refused(
        call(
            &f.app,
            &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
            &f.operator,
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "policyRosterSelections": [
                    {"policyId": policy_id, "revision": 1, "asOfOn": future_str}
                ],
            })),
        )
        .await,
        &[json!({
            "kind": "policy_roster",
            "policyId": policy_id,
            "revision": 1,
            "asOfOn": future_str,
        })],
    );

    // 3. Re-sending the exact same (policy, rev, asOfOn, roundId=r1) returns 200 OK idempotently.
    let (status, replay) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 1, "asOfOn": today_str, "roundId": r1_id}
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");

    // 4. Unknown, cross-policy, and post-cutoff roundId on /evidence are ALWAYS refused with 409
    // selection_unavailable (never 200 OK).
    for (bad_as_of, bad_round_id) in [
        (today_str.as_str(), "999999"),
        (today_str.as_str(), other_round_id.as_str()),
        (yesterday_str.as_str(), r1_id.as_str()),
    ] {
        assert_refused(
            call(
                &f.app,
                &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
                &f.operator,
                Some(json!({
                    "workspaceId": f.workspace,
                    "memberId": "operator",
                    "policyRosterSelections": [
                        {
                            "policyId": policy_id,
                            "revision": 1,
                            "asOfOn": bad_as_of,
                            "roundId": bad_round_id,
                        }
                    ],
                })),
            )
            .await,
            &[json!({
                "kind": "policy_roster",
                "policyId": policy_id,
                "revision": 1,
                "asOfOn": bad_as_of,
                "roundId": bad_round_id,
            })],
        );
    }

    // 5. Adding Round 2 on the SAME (policy_id, revision=1, asOfOn=today) succeeds with 201 and
    // freezes both rounds distinctly (Round 1 has 1 acked, Round 2 has 0 acked).
    let (status, added_r2) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 1, "asOfOn": today_str, "roundId": r2_id}
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added_r2}");

    let (status, detail) = call(&f.app, &format!("{ENGAGEMENTS}/{eng_id}"), &f.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let rosters = detail["policyRosters"].as_array().unwrap();
    assert_eq!(rosters.len(), 2, "{detail}");
    assert_eq!(rosters[0]["roundNumber"], 1);
    assert_eq!(rosters[0]["counts"]["acknowledged"], 1);
    assert_eq!(rosters[1]["roundNumber"], 2);
    assert_eq!(rosters[1]["counts"]["acknowledged"], 0);

    // 5b. HTTP engagement roster export filenames include `-round-{n}` (353-52).
    let r1_roster_id = rosters[0]["id"].as_str().unwrap();
    let r2_roster_id = rosters[1]["id"].as_str().unwrap();
    for (rid, round_num) in [(r1_roster_id, 1), (r2_roster_id, 2)] {
        let (status, hdrs, _) = get_raw_with_headers(
            &f.app,
            &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{rid}/export?format=csv"),
            &f.auditor,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            hdrs[header::CONTENT_DISPOSITION],
            format!(
                "attachment; filename=\"policy-{policy_id}-r1-roster-{today_str}-round-{round_num}.csv\"; filename*=UTF-8''policy-{policy_id}-r1-roster-{today_str}-round-{round_num}.csv"
            )
        );
    }

    // 5c. Legacy round_id IS NULL assignment alongside rounds keeps omitted-vs-explicit roundId
    // parity across preview, frozen engagement roster, and Add Evidence deduplication (353-42),
    // and unrounded legacy exports omit `-round-` in Content-Disposition (353-52).
    let _ = f.participant("p3-legacy", "Legacy Staff").await;
    let (status, leg_assign) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "mr-legacy-p3",
            "recipientMemberId": "p3-legacy",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{leg_assign}");
    let leg_aid: i64 = leg_assign["assignment"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE policy_acknowledgement_assignments
         SET assigned_at = statement_timestamp() - interval '5 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(leg_aid)
    .execute(&f.pool)
    .await
    .unwrap();

    // Preview omitting roundId resolves Round 2 and matches the frozen explicit-roundId Round 2
    // roster bit-for-bit (rows, counts, rosterDigest — never merging legacy p3).
    let (status, preview_omitted) = call(
        &f.app,
        &format!("{POLICIES}/{policy_id}/revisions/1/roster?asOf={today_str}"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview_omitted}");
    let (status, frozen_r2_detail) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{r2_roster_id}"),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{frozen_r2_detail}");
    assert_eq!(preview_omitted["roundId"], r2_id);
    assert_eq!(
        preview_omitted["counts"],
        frozen_r2_detail["roster"]["counts"]
    );
    assert_eq!(preview_omitted["rows"], frozen_r2_detail["roster"]["rows"]);
    assert_eq!(
        preview_omitted["rosterDigest"],
        frozen_r2_detail["roster"]["rosterDigest"]
    );

    // Add Evidence omitting roundId deduplicates against the already-held explicit Round 2 roster.
    let (status, dedup_omitted) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 1, "asOfOn": today_str}
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dedup_omitted}");

    // Freezing an earlier date (before any round existed) captures the legacy row with
    // roundNumber = null and exports without `-round-` in Content-Disposition.
    let legacy_day_str = (today - Days::new(2)).format("%Y-%m-%d").to_string();
    let (status, added_legacy) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 1, "asOfOn": legacy_day_str}
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added_legacy}");
    let (status, detail_with_legacy) =
        call(&f.app, &format!("{ENGAGEMENTS}/{eng_id}"), &f.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{detail_with_legacy}");
    let legacy_roster = detail_with_legacy["policyRosters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["asOfOn"] == legacy_day_str)
        .unwrap();
    assert!(legacy_roster["roundNumber"].is_null(), "{legacy_roster}");
    let legacy_roster_id = legacy_roster["id"].as_str().unwrap();
    let (status, leg_hdrs, _) = get_raw_with_headers(
        &f.app,
        &format!("{ENGAGEMENTS}/{eng_id}/policy-rosters/{legacy_roster_id}/export?format=csv"),
        &f.auditor,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        leg_hdrs[header::CONTENT_DISPOSITION],
        format!(
            "attachment; filename=\"policy-{policy_id}-r1-roster-{legacy_day_str}.csv\"; filename*=UTF-8''policy-{policy_id}-r1-roster-{legacy_day_str}.csv"
        )
    );

    // 6. Creating an engagement with BOTH rounds simultaneously succeeds and exports deterministic
    // non-colliding `round-1` and `round-2` ZIP paths that verify offline.
    let both = f
        .create_and_release(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "eng-mr-both",
            "title": "Both Rounds Audit",
            "reviewerMemberId": "auditor",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyRosterSelections": [
                {"policyId": policy_id, "revision": 1, "asOfOn": today_str, "roundId": r1_id},
                {"policyId": policy_id, "revision": 1, "asOfOn": today_str, "roundId": r2_id},
            ],
        }))
        .await;
    let both_id = both["id"].as_str().unwrap().to_owned();
    let (status, _, zip_bytes) = post_raw(
        &f.app,
        &format!("{ENGAGEMENTS}/{both_id}/export"),
        &f.auditor,
        json!({"workspaceId": f.workspace, "memberId": "auditor"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, history) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{both_id}/exports"),
        &f.auditor,
        None,
    )
    .await;
    let fp = history["signingFingerprint"].as_str().unwrap();
    let report = verify(&mut Cursor::new(&zip_bytes), Some(fp));
    assert!(report.passed(), "{}", report.render());
    let archive_names: Vec<String> = files(&zip_bytes).into_iter().map(|(n, _)| n).collect();
    for expected in [
        format!("policy-rosters/{policy_id}/r1/{today_str}/round-1/roster.csv"),
        format!("policy-rosters/{policy_id}/r1/{today_str}/round-1/roster.json"),
        format!("policy-rosters/{policy_id}/r1/{today_str}/round-2/roster.csv"),
        format!("policy-rosters/{policy_id}/r1/{today_str}/round-2/roster.json"),
    ] {
        assert!(
            archive_names.contains(&expected),
            "missing {expected} in {archive_names:?}"
        );
    }
}
