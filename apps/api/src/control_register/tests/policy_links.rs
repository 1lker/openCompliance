use super::*;
use crate::control_register::starter_controls::library::{self, Library};
use crate::framework_packs::catalogue;
use std::collections::BTreeSet;

const POLICIES: &str = "/api/program/policies";
const REQUIRED: &str = "/api/program/policies/required";
const PACKS: &str = "/api/framework-packs/shipped";
const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");
const ISO: (&str, &str) = ("iso-iec-27001", "2022");
const GDPR: (&str, &str) = ("eu-gdpr", "2016-679");
const KVKK: (&str, &str) = ("tr-kvkk", "6698-2024");
const GUIDE: (&str, &str) = ("tr-big-rehberi", "1.1-2026-03");
const ESSENTIAL_EIGHT: (&str, &str) = ("au-essential-eight", "2023-11-ism-2026.09.4");
const CHANGE_APPROVAL: &str = "Independent approval of production changes";

struct Setup {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    approver: String,
}

async fn setup() -> Setup {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    Setup {
        pool,
        app,
        workspace,
        operator,
        approver,
    }
}

fn shipped() -> &'static Library {
    match library::shipped() {
        Ok(library) => library,
        Err(error) => panic!("{}", error.status()),
    }
}

/// Titles of the starter controls that carry a policy one of `packs` lists.
fn listed_controls(packs: &[(&str, &str)]) -> Vec<&'static str> {
    let entries: BTreeSet<&str> = packs
        .iter()
        .flat_map(|(framework, edition)| catalogue::required_policies(framework, edition))
        .map(|item| item.starter_control.as_str())
        .collect();
    shipped()
        .entries
        .iter()
        .filter(|entry| entries.contains(entry.id.as_str()))
        .map(|entry| entry.title.as_str())
        .collect()
}

impl Setup {
    fn actor(&self, member: &str, request: &str) -> Value {
        json!({"workspaceId":self.workspace,"memberId":member,"requestId":request})
    }

    async fn set_active(&self, (framework, edition): (&str, &str), active: bool) {
        // Each change is a new request; reusing an ID would replay the earlier change.
        static REQUESTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let request = REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut body = self.actor("operator", &format!("{framework}-{active}-{request}"));
        body["active"] = json!(active);
        let (status, response) = call(
            &self.app,
            &format!("{PACKS}/{framework}/{edition}/activation"),
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");
    }

    async fn adopt(&self, packs: &[(&str, &str)]) {
        let entries: Vec<&str> = shipped()
            .entries
            .iter()
            .filter(|entry| {
                packs
                    .iter()
                    .any(|(framework, edition)| !entry.codes(framework, edition).is_empty())
            })
            .map(|entry| entry.id.as_str())
            .collect();
        let mut body = self.actor("operator", "adopt");
        body["libraryVersion"] = json!(shipped().version);
        body["packs"] = json!(
            packs
                .iter()
                .map(|(framework, edition)| json!({"framework":framework,"edition":edition}))
                .collect::<Vec<_>>()
        );
        body["entryIds"] = json!(entries);
        body["ownerMemberId"] = json!("operator");
        let (status, response) = call(
            &self.app,
            "/api/starter-controls/adoptions",
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{response}");
    }

    async fn control(&self, title: &str) -> String {
        let id: i64 = sqlx::query_scalar(
            "SELECT id FROM program_controls WHERE workspace_id = $1 AND title = $2",
        )
        .bind(&self.workspace)
        .bind(title)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        id.to_string()
    }

    async fn policy(&self, request: &str, title: &str) -> String {
        let mut body = self.actor("operator", request);
        body["title"] = json!(title);
        body["content"] =
            json!("Changes to production are approved by someone other than the author.");
        let (status, created) = call(&self.app, POLICIES, Some(&self.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["revision"]["policyId"].as_str().unwrap().to_owned()
    }

    async fn approve(&self, policy: &str, revision: i32, request: &str) {
        let today: String =
            sqlx::query_scalar("SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date)::text")
                .fetch_one(&self.pool)
                .await
                .unwrap();
        let mut body = self.actor("approver", request);
        body["decision"] = json!("approved");
        body["reason"] = json!("Ready.");
        body["effectiveFrom"] = json!(today);
        let (status, approved) = call(
            &self.app,
            &format!("{POLICIES}/{policy}/revisions/{revision}/review"),
            Some(&self.approver),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{approved}");
    }

    async fn link(&self, policy: &str, request: &str, controls: &[&str]) -> (StatusCode, Value) {
        let mut body = self.actor("operator", request);
        body["controlIds"] = json!(controls);
        call(
            &self.app,
            &format!("{POLICIES}/{policy}/controls"),
            Some(&self.operator),
            Some(body),
        )
        .await
    }

    async fn unlink(&self, policy: &str, link: &str, request: &str) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{POLICIES}/{policy}/controls/{link}/unlink"),
            Some(&self.operator),
            Some(self.actor("operator", request)),
        )
        .await
    }

    async fn restore(&self, policy: &str, link: &str, unlink_request: &str) -> (StatusCode, Value) {
        self.restore_as(
            (&self.operator, &self.workspace, "operator"),
            policy,
            link,
            unlink_request,
        )
        .await
    }

    async fn restore_as(
        &self,
        (cookie, workspace, member): (&str, &str, &str),
        policy: &str,
        link: &str,
        unlink_request: &str,
    ) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("{POLICIES}/{policy}/controls/{link}/restore"),
            Some(cookie),
            Some(json!({
                "workspaceId": workspace,
                "memberId": member,
                "unlinkRequestId": unlink_request,
            })),
        )
        .await
    }

    async fn activity(&self, kind: &str) -> Vec<Value> {
        let (status, activity) = call(
            &self.app,
            "/api/workspace/activity",
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{activity}");
        activity["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["kind"] == kind)
            .cloned()
            .collect()
    }

    async fn required(&self) -> Vec<Value> {
        self.required_page().await["required"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn required_page(&self) -> Value {
        let (status, page) = call(&self.app, REQUIRED, Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page["nextAfter"].is_null());
        page
    }

    async fn adopt_entries(&self, packs: &[(&str, &str)], entries: &[&str], request: &str) {
        let mut body = self.actor("operator", request);
        body["libraryVersion"] = json!(shipped().version);
        body["packs"] = json!(
            packs
                .iter()
                .map(|(framework, edition)| json!({"framework":framework,"edition":edition}))
                .collect::<Vec<_>>()
        );
        body["entryIds"] = json!(entries);
        body["ownerMemberId"] = json!("operator");
        let (status, response) = call(
            &self.app,
            "/api/starter-controls/adoptions",
            Some(&self.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{response}");
    }

    async fn exclude(&self, title: &str) {
        sqlx::query(
            "UPDATE program_controls SET applicability = 'excluded', applicability_rationale = 'Out of scope'
             WHERE workspace_id = $1 AND title = $2",
        )
        .bind(&self.workspace)
        .bind(title)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn events(&self, kind: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2",
        )
        .bind(&self.workspace)
        .bind(kind)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

/// The starter library entry with this title.
fn entry_id(title: &str) -> &'static str {
    shipped()
        .entries
        .iter()
        .find(|entry| entry.title == title)
        .unwrap_or_else(|| panic!("no starter entry {title}"))
        .id
        .as_str()
}

/// The requirement codes `pack`'s list gives the policy its starter control `entry` carries.
fn listed_codes((framework, edition): (&str, &str), entry: &str) -> Vec<String> {
    catalogue::required_policies(framework, edition)
        .iter()
        .find(|item| item.starter_control == entry)
        .unwrap_or_else(|| panic!("{framework} does not list {entry}"))
        .requirements
        .clone()
}

fn row<'a>(rows: &'a [Value], title: &str) -> &'a Value {
    rows.iter()
        .find(|row| row["controlTitle"] == title)
        .unwrap_or_else(|| panic!("no required row for {title}"))
}

fn titles(rows: &[Value]) -> Vec<String> {
    let mut titles: Vec<String> = rows
        .iter()
        .map(|row| row["controlTitle"].as_str().unwrap().to_owned())
        .collect();
    titles.sort();
    titles
}

fn sorted(titles: Vec<&str>) -> Vec<String> {
    let mut titles: Vec<String> = titles.into_iter().map(str::to_owned).collect();
    titles.sort();
    titles
}

fn identifiers(requirements: &Value, framework: &str) -> Vec<String> {
    requirements
        .as_array()
        .unwrap()
        .iter()
        .filter(|requirement| requirement["framework"] == framework)
        .map(|requirement| requirement["identifier"].as_str().unwrap().to_owned())
        .collect()
}

async fn requirement_policies(
    setup: &Setup,
    (framework, edition): (&str, &str),
    code: &str,
) -> Vec<Value> {
    let (status, view) = call(
        &setup.app,
        &format!("{PACKS}/{framework}/{edition}/requirements"),
        Some(&setup.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|requirement| requirement["identifier"] == code)
        .unwrap()["policies"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn required_policies_list_policy_controls_and_links_show_state_and_keep_history() {
    let setup = setup().await;
    for pack in [SOC2, ISO, GDPR] {
        setup.set_active(pack, true).await;
    }
    setup.adopt(&[SOC2, ISO, GDPR]).await;

    let rows = setup.required().await;
    assert_eq!(titles(&rows), sorted(listed_controls(&[SOC2, ISO, GDPR])));
    for row in &rows {
        assert_eq!(row["status"], "missing", "{row}");
        assert!(row["policies"].as_array().unwrap().is_empty());
        assert!(!row["requirements"].as_array().unwrap().is_empty());
    }

    let change = setup.control(CHANGE_APPROVAL).await;
    let rules = setup.control("Access control rules").await;
    let incident = setup.control("Incident response plan").await;
    let published = setup.policy("published", "Change management policy").await;
    setup.approve(&published, 1, "approve-1").await;

    let (status, linked) = setup
        .link(&published, "link-change", &[&change, &rules])
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let links = linked["links"].as_array().unwrap();
    assert_eq!(links.len(), 2);
    assert!(
        links
            .iter()
            .all(|link| link["policyRevision"] == 1 && link["controlRevision"] == 1)
    );
    assert_eq!(
        setup
            .link(&published, "link-change", &[&rules, &change])
            .await,
        (StatusCode::OK, linked.clone())
    );
    assert_eq!(
        setup.link(&published, "link-change", &[&change]).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    assert_eq!(
        setup.link(&published, "link-again", &[&change]).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"control_already_linked"})
        )
    );
    assert_eq!(setup.events("policy_control_linked").await, 2);

    let (status, on_control) = call(
        &setup.app,
        &format!("/api/controls/{change}/policies"),
        Some(&setup.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{on_control}");
    let link = &on_control["links"][0];
    assert_eq!(link["policy"]["policyId"], published.as_str());
    assert_eq!(link["policy"]["state"], "in_force");
    assert_eq!(link["policy"]["inForceRevision"], 1);
    assert!(link["unlinkedAt"].is_null());
    assert_eq!(
        identifiers(&link["requirements"], SOC2.0),
        ["CC5.2", "CC8.1"]
    );
    assert_eq!(identifiers(&link["requirements"], ISO.0), ["A.8.32"]);
    for (pack, code) in [(SOC2, "CC8.1"), (ISO, "A.8.32")] {
        let policies = requirement_policies(&setup, pack, code).await;
        assert_eq!(policies.len(), 1, "{code}");
        assert_eq!(policies[0]["policyId"], published.as_str());
        assert_eq!(policies[0]["inForceRevision"], 1);
    }
    assert!(requirement_policies(&setup, ISO, "A.8.25").await.is_empty());

    let rows = setup.required().await;
    let access_rules = row(&rows, "Access control rules");
    assert_eq!(access_rules["status"], "in_force");
    assert_eq!(access_rules["policies"][0]["policy"]["inForceRevision"], 1);
    assert!(
        rows.iter()
            .all(|row| row["controlTitle"] != CHANGE_APPROVAL)
    );

    let draft = setup.policy("draft", "Incident response policy").await;
    let (status, linked_draft) = setup.link(&draft, "link-draft", &[&incident]).await;
    assert_eq!(status, StatusCode::CREATED, "{linked_draft}");
    let rows = setup.required().await;
    let incident_row = row(&rows, "Incident response plan");
    assert_eq!(incident_row["status"], "missing");
    assert_eq!(incident_row["policies"][0]["policy"]["state"], "draft");
    assert!(incident_row["policies"][0]["policy"]["inForceRevision"].is_null());

    let mut revise = setup.actor("operator", "revise");
    revise["expectedRevision"] = json!(1);
    revise["title"] = json!("Change management policy");
    revise["content"] = json!("Every production change is approved by a second engineer.");
    revise["changeClass"] = json!("material");
    let (status, revised) = call(
        &setup.app,
        &format!("{POLICIES}/{published}/revisions"),
        Some(&setup.operator),
        Some(revise),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let rows = setup.required().await;
    let kept = &row(&rows, "Access control rules")["policies"][0]["policy"];
    assert_eq!(
        (kept["state"].as_str(), kept["currentRevision"].as_i64()),
        (Some("draft"), Some(2))
    );
    assert_eq!(kept["inForceRevision"], 1);
    assert_eq!(row(&rows, "Access control rules")["status"], "in_force");
    setup.approve(&published, 2, "approve-2").await;
    let rows = setup.required().await;
    assert_eq!(
        row(&rows, "Access control rules")["policies"][0]["policy"]["inForceRevision"],
        2
    );

    let rules_link = links
        .iter()
        .find(|link| link["controlId"] == rules.as_str())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let unlink_path = format!("{POLICIES}/{published}/controls/{rules_link}/unlink");
    let (status, ended) = call(
        &setup.app,
        &unlink_path,
        Some(&setup.operator),
        Some(setup.actor("operator", "unlink")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert!(ended["link"]["unlinkedAt"].is_string());
    assert_eq!(ended["link"]["unlinkedBy"]["id"], "operator");
    assert_eq!(
        call(
            &setup.app,
            &unlink_path,
            Some(&setup.operator),
            Some(setup.actor("operator", "unlink"))
        )
        .await,
        (StatusCode::OK, ended.clone())
    );
    assert_eq!(
        call(
            &setup.app,
            &unlink_path,
            Some(&setup.operator),
            Some(setup.actor("operator", "unlink-again"))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"link_already_ended"}))
    );
    let change_link = links
        .iter()
        .find(|link| link["controlId"] == change.as_str())
        .unwrap()["id"]
        .as_str()
        .unwrap();
    assert_eq!(
        setup.unlink(&published, change_link, "unlink").await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    assert_eq!(setup.events("policy_control_unlinked").await, 1);
    let rows = setup.required().await;
    assert_eq!(row(&rows, "Access control rules")["status"], "missing");
    assert!(
        row(&rows, "Access control rules")["policies"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (status, history) = call(
        &setup.app,
        &format!("{POLICIES}/{published}/controls"),
        Some(&setup.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let history = history["links"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    let earlier = history
        .iter()
        .find(|link| link["id"] == rules_link.as_str())
        .unwrap();
    assert!(earlier["unlinkedAt"].is_string());
    assert_eq!(earlier["controlTitle"], "Access control rules");
    let (status, relinked) = setup.link(&published, "relink", &[&rules]).await;
    assert_eq!(status, StatusCode::CREATED, "{relinked}");
    assert_eq!(relinked["links"][0]["policyRevision"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn link_and_unlink_entries_name_each_control_and_its_revision() {
    let setup = setup().await;
    setup.set_active(SOC2, true).await;
    setup.adopt(&[SOC2]).await;
    let change = setup.control(CHANGE_APPROVAL).await;
    let rules = setup.control("Access control rules").await;
    let policy = setup.policy("policy", "Change management policy").await;
    let (status, linked) = setup.link(&policy, "link", &[&change, &rules]).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");

    let mut named: Vec<(String, String, i64)> = setup
        .activity("policy_control_linked")
        .await
        .iter()
        .map(|event| {
            assert_eq!(event["policyId"], policy.as_str(), "{event}");
            (
                event["controlId"].as_str().unwrap().to_owned(),
                event["controlTitle"].as_str().unwrap().to_owned(),
                event["controlRevision"].as_i64().unwrap(),
            )
        })
        .collect();
    named.sort();
    let mut expected = vec![
        (change.clone(), CHANGE_APPROVAL.to_owned(), 1),
        (rules.clone(), "Access control rules".to_owned(), 1),
    ];
    expected.sort();
    assert_eq!(named, expected);

    let rules_link = linked["links"]
        .as_array()
        .unwrap()
        .iter()
        .find(|link| link["controlId"] == rules.as_str())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, ended) = setup.unlink(&policy, &rules_link, "unlink").await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    let unlinked = setup.activity("policy_control_unlinked").await;
    assert_eq!(unlinked.len(), 1);
    assert_eq!(unlinked[0]["controlId"], rules.as_str());
    assert_eq!(unlinked[0]["controlTitle"], "Access control rules");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retired_policys_links_stop_counting_and_can_be_ended() {
    let setup = setup().await;
    setup.set_active(SOC2, true).await;
    setup.adopt(&[SOC2]).await;
    let rules = setup.control("Access control rules").await;
    let policy = setup.policy("policy", "Access policy").await;
    setup.approve(&policy, 1, "approve").await;
    let (status, linked) = setup.link(&policy, "link", &[&rules]).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["links"][0]["current"], true);
    let link = linked["links"][0]["id"].as_str().unwrap().to_owned();
    let codes = identifiers(&linked["links"][0]["requirements"], SOC2.0);
    assert!(!codes.is_empty());
    let (status, retired) = call(
        &setup.app,
        &format!("{POLICIES}/{policy}/retire"),
        Some(&setup.operator),
        Some(setup.actor("operator", "retire")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");

    let rows = setup.required().await;
    let access = row(&rows, "Access control rules");
    assert_eq!(access["status"], "missing");
    assert!(
        access["policies"].as_array().unwrap().is_empty(),
        "{access}"
    );
    let (status, on_control) = call(
        &setup.app,
        &format!("/api/controls/{rules}/policies"),
        Some(&setup.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{on_control}");
    assert_eq!(on_control["links"][0]["current"], false);
    assert!(on_control["links"][0]["unlinkedAt"].is_null());
    for code in &codes {
        assert!(
            requirement_policies(&setup, SOC2, code).await.is_empty(),
            "{code}"
        );
    }

    let (status, ended) = setup.unlink(&policy, &link, "unlink").await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert!(ended["link"]["unlinkedAt"].is_string());
    assert_eq!(ended["link"]["current"], false);
    assert_eq!(setup.events("policy_control_unlinked").await, 1);
    assert_eq!(
        setup.link(&policy, "link-again", &[&rules]).await,
        (StatusCode::CONFLICT, json!({"error":"policy_retired"}))
    );
    assert_eq!(
        setup.restore(&policy, &link, "unlink").await,
        (StatusCode::CONFLICT, json!({"error":"policy_retired"}))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn undoing_an_unlink_restores_the_same_link_and_is_refused_once_the_link_changed() {
    let setup = setup().await;
    setup.set_active(SOC2, true).await;
    setup.adopt(&[SOC2]).await;
    let rules = setup.control("Access control rules").await;
    let policy = setup.policy("policy", "Access policy").await;
    let (status, linked) = setup.link(&policy, "link", &[&rules]).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let original = linked["links"][0].clone();
    let link = original["id"].as_str().unwrap().to_owned();

    let (status, ended) = setup.unlink(&policy, &link, "unlink-1").await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    let (status, restored) = setup.restore(&policy, &link, "unlink-1").await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    for field in [
        "id",
        "controlId",
        "policyRevision",
        "controlRevision",
        "linkedAt",
        "linkedByMemberId",
        "linkedBy",
    ] {
        assert_eq!(restored["link"][field], original[field], "{field}");
    }
    assert!(restored["link"]["unlinkedAt"].is_null(), "{restored}");
    assert!(
        restored["link"]["unlinkedByMemberId"].is_null(),
        "{restored}"
    );
    assert_eq!(restored["link"]["current"], true);

    // The policy still has one link, current, and no ended copy of it.
    let (status, page) = call(
        &setup.app,
        &format!("{POLICIES}/{policy}/controls"),
        Some(&setup.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["links"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["links"][0], restored["link"]);

    // Activity keeps the link, the unlink and the restore, each naming the control; the restore
    // reads as a restore, not as a second link.
    assert_eq!(setup.events("policy_control_unlinked").await, 1);
    let linked_events = setup.activity("policy_control_linked").await;
    assert_eq!(linked_events.len(), 1, "{linked_events:?}");
    let restored_events = setup.activity("policy_control_link_restored").await;
    assert_eq!(restored_events.len(), 1, "{restored_events:?}");
    assert!(
        linked_events
            .iter()
            .chain(&restored_events)
            .all(|event| event["controlId"] == rules.as_str()
                && event["policyId"] == policy.as_str())
    );

    // A retry of the same undo answers the current link and records nothing more.
    let (status, again) = setup.restore(&policy, &link, "unlink-1").await;
    assert_eq!(
        (status, &again["link"]),
        (StatusCode::OK, &restored["link"])
    );
    assert_eq!(setup.events("policy_control_linked").await, 1);
    assert_eq!(setup.events("policy_control_link_restored").await, 1);

    // Ended again by a later unlink, the first undo no longer applies.
    let (status, ended) = setup.unlink(&policy, &link, "unlink-2").await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(
        setup.restore(&policy, &link, "unlink-1").await,
        (StatusCode::CONFLICT, json!({"error":"link_changed"}))
    );
    // Only the member who unlinked can undo it.
    assert_eq!(
        setup
            .restore_as(
                (&setup.approver, &setup.workspace, "approver"),
                &policy,
                &link,
                "unlink-2"
            )
            .await,
        (StatusCode::CONFLICT, json!({"error":"link_changed"}))
    );
    assert_eq!(setup.events("policy_control_linked").await, 1);
    assert_eq!(setup.events("policy_control_link_restored").await, 1);

    // Once the control is linked again, the old link is not brought back beside it.
    let (status, relinked) = setup.link(&policy, "link-2", &[&rules]).await;
    assert_eq!(status, StatusCode::CREATED, "{relinked}");
    assert_eq!(
        setup.restore(&policy, &link, "unlink-2").await,
        (
            StatusCode::CONFLICT,
            json!({"error":"control_already_linked"})
        )
    );
    assert_eq!(setup.events("policy_control_linked").await, 2);

    // Another workspace's link answers exactly like a missing one and changes nothing.
    let elsewhere = access::random_token().unwrap();
    let foreign = sign_in(
        &setup.pool,
        &setup.app,
        &elsewhere,
        "operator",
        Role::Operator,
    )
    .await;
    let foreign_answer = setup
        .restore_as(
            (&foreign, &elsewhere, "operator"),
            &policy,
            &link,
            "unlink-2",
        )
        .await;
    let missing_answer = setup
        .restore_as(
            (&foreign, &elsewhere, "operator"),
            "999999999",
            "999999999",
            "unlink-2",
        )
        .await;
    assert_eq!(
        foreign_answer,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    assert_eq!(foreign_answer, missing_answer);
    let (status, page) = call(
        &setup.app,
        &format!("{POLICIES}/{policy}/controls"),
        Some(&setup.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let ended: Vec<&Value> = page["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["id"] == link.as_str())
        .collect();
    assert_eq!(ended.len(), 1);
    assert!(ended[0]["unlinkedAt"].is_string(), "{page}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_required_row_counts_acknowledgements_of_the_revision_in_force() {
    let setup = setup().await;
    setup.set_active(SOC2, true).await;
    setup.adopt(&[SOC2]).await;
    let rules = setup.control("Access control rules").await;
    let policy = setup.policy("policy", "Access policy").await;
    let (status, linked) = setup.link(&policy, "link", &[&rules]).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let draft = row(&setup.required().await, "Access control rules")["policies"][0].clone();
    assert!(draft["acknowledgements"].is_null(), "{draft}");
    assert_eq!(listed_acknowledgements(&setup, &policy).await, Value::Null);

    setup.approve(&policy, 1, "approve").await;
    let mut sessions = Vec::new();
    for recipient in ["lena", "marco"] {
        let session = sign_in(
            &setup.pool,
            &setup.app,
            &setup.workspace,
            recipient,
            Role::Participant,
        )
        .await;
        let mut body = setup.actor("operator", &format!("assign-{recipient}"));
        body["recipientMemberId"] = json!(recipient);
        let (status, assigned) = call(
            &setup.app,
            &format!("{POLICIES}/{policy}/revisions/1/acknowledgements"),
            Some(&setup.operator),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{assigned}");
        sessions.push((
            recipient,
            session,
            assigned["assignment"]["id"].as_str().unwrap().to_owned(),
        ));
    }
    let (recipient, session, assignment) = &sessions[0];
    let path = format!("/api/policy-acknowledgements/{assignment}");
    let (status, detail) = call(&setup.app, &path, Some(session), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let mut body = setup.actor(recipient, "acknowledge");
    body["revisionDigest"] = detail["policy"]["revisionDigest"].clone();
    let (status, acknowledged) = call(
        &setup.app,
        &format!("{path}/acknowledge"),
        Some(session),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{acknowledged}");

    let in_force = row(&setup.required().await, "Access control rules")["policies"][0].clone();
    assert_eq!(
        in_force["acknowledgements"],
        json!({"assigned":2,"acknowledged":1}),
        "{in_force}"
    );
    assert_eq!(
        listed_acknowledgements(&setup, &policy).await,
        json!({"policyId":policy,"revision":1,"assigned":2,"acknowledged":1}),
        "the register's list carries the same counts as the required row"
    );

    let mut body = setup.actor("operator", "revise");
    body["expectedRevision"] = json!(1);
    body["title"] = json!("Access policy");
    body["content"] = json!("Access is granted by role and reviewed every quarter.");
    body["changeClass"] = json!("material");
    let (status, revised) = call(
        &setup.app,
        &format!("{POLICIES}/{policy}/revisions"),
        Some(&setup.operator),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    setup.approve(&policy, 2, "approve-2").await;
    sign_in(
        &setup.pool,
        &setup.app,
        &setup.workspace,
        "nadia",
        Role::Participant,
    )
    .await;
    let mut body = setup.actor("operator", "assign-nadia");
    body["recipientMemberId"] = json!("nadia");
    let (status, assigned) = call(
        &setup.app,
        &format!("{POLICIES}/{policy}/revisions/2/acknowledgements"),
        Some(&setup.operator),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{assigned}");
    let in_force = row(&setup.required().await, "Access control rules")["policies"][0].clone();
    assert_eq!(in_force["policy"]["inForceRevision"], 2, "{in_force}");
    assert_eq!(
        in_force["acknowledgements"],
        json!({"assigned":1,"acknowledged":0}),
        "{in_force}"
    );
    assert_eq!(
        listed_acknowledgements(&setup, &policy).await,
        json!({"policyId":policy,"revision":2,"assigned":1,"acknowledged":0}),
    );
}

/// The policy's entry in the register list's `acknowledgements`, or null when it has none.
async fn listed_acknowledgements(setup: &Setup, policy: &str) -> Value {
    let (status, page) = call(&setup.app, POLICIES, Some(&setup.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["acknowledgements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["policyId"] == policy)
        .cloned()
        .unwrap_or(Value::Null)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn more_than_a_page_of_controls_is_refused_with_its_own_code() {
    let setup = setup().await;
    let policy = setup.policy("policy", "Change management policy").await;
    let controls: Vec<String> = (1..=crate::control_register::PAGE_SIZE as i64 + 1)
        .map(|id| id.to_string())
        .collect();
    let controls: Vec<&str> = controls.iter().map(String::as_str).collect();
    assert_eq!(
        setup.link(&policy, "too-many", &controls).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"too_many_controls"})
        )
    );
    assert_eq!(setup.events("policy_control_linked").await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn deactivating_a_framework_hides_its_rows_and_keeps_the_links() {
    let setup = setup().await;
    setup.set_active(GDPR, true).await;
    setup.adopt(&[GDPR]).await;
    let expected = sorted(listed_controls(&[GDPR]));
    assert!(!expected.is_empty());
    assert_eq!(titles(&setup.required().await), expected);
    let notice = setup.control("Data protection policy").await;
    let policy = setup.policy("privacy", "Data protection policy").await;
    let (status, linked) = setup.link(&policy, "link", &[&notice]).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert!(!identifiers(&linked["links"][0]["requirements"], GDPR.0).is_empty());

    setup.set_active(GDPR, false).await;
    assert!(setup.required().await.is_empty());
    let (status, kept) = call(
        &setup.app,
        &format!("{POLICIES}/{policy}/controls"),
        Some(&setup.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{kept}");
    assert!(kept["links"][0]["unlinkedAt"].is_null());
    assert!(
        kept["links"][0]["requirements"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    setup.set_active(GDPR, true).await;
    let rows = setup.required().await;
    assert_eq!(titles(&rows), expected);
    assert_eq!(
        row(&rows, "Data protection policy")["policies"][0]["policy"]["policyId"],
        policy.as_str()
    );
}

/// Each framework's need on a row, as `framework:need` pairs.
fn needs(row: &Value) -> Vec<String> {
    let mut needs: Vec<String> = row["needs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|need| {
            format!(
                "{}:{}",
                need["framework"].as_str().unwrap(),
                need["need"].as_str().unwrap()
            )
        })
        .collect();
    needs.sort();
    needs
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rows_follow_each_packs_policy_list_with_its_need_and_the_controls_applicability() {
    let setup = setup().await;
    for pack in [SOC2, ISO, GDPR] {
        setup.set_active(pack, true).await;
    }
    setup.adopt(&[SOC2, ISO, GDPR]).await;

    let rows = setup.required().await;
    assert_eq!(titles(&rows), sorted(listed_controls(&[SOC2, ISO, GDPR])));
    assert!(
        rows.iter()
            .all(|row| row["controlTitle"] != "Secure development practices")
    );
    let access = row(&rows, "Access control rules");
    assert_eq!(access["title"], "Access control policy");
    assert_eq!(
        needs(access),
        [
            "aicpa-soc2-security:expected_by_auditors",
            "iso-iec-27001:required_when_applicable"
        ]
    );
    assert_eq!(
        needs(row(&rows, "Information security policy")),
        [
            "aicpa-soc2-security:expected_by_auditors",
            "iso-iec-27001:required"
        ]
    );
    assert_eq!(
        needs(row(&rows, "Backup policy")),
        ["iso-iec-27001:required_when_applicable"]
    );
    assert_eq!(
        needs(row(&rows, "Data protection policy")),
        ["eu-gdpr:required_when_proportionate"]
    );

    for title in [
        "Access control rules",
        "Backup policy",
        "Information security policy",
    ] {
        setup.exclude(title).await;
    }
    let rows = setup.required().await;
    assert!(
        rows.iter()
            .all(|row| row["controlTitle"] != "Backup policy")
    );
    assert_eq!(
        needs(row(&rows, "Access control rules")),
        ["aicpa-soc2-security:expected_by_auditors"]
    );
    assert_eq!(
        needs(row(&rows, "Information security policy")),
        [
            "aicpa-soc2-security:expected_by_auditors",
            "iso-iec-27001:required"
        ]
    );

    setup.set_active(SOC2, false).await;
    let rows = setup.required().await;
    assert!(
        rows.iter()
            .all(|row| row["controlTitle"] != "Access control rules")
    );
    assert_eq!(titles(&rows).len(), listed_controls(&[ISO, GDPR]).len() - 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_operators_of_the_workspace_read_or_change_policy_links() {
    let setup = setup().await;
    let reviewer = sign_in(
        &setup.pool,
        &setup.app,
        &setup.workspace,
        "reviewer",
        Role::Reviewer,
    )
    .await;
    let tester = sign_in(
        &setup.pool,
        &setup.app,
        &setup.workspace,
        "tester",
        Role::Tester,
    )
    .await;
    let participant = sign_in(
        &setup.pool,
        &setup.app,
        &setup.workspace,
        "staff",
        Role::Participant,
    )
    .await;
    let elsewhere = access::random_token().unwrap();
    let foreign = sign_in(
        &setup.pool,
        &setup.app,
        &elsewhere,
        "operator",
        Role::Operator,
    )
    .await;
    setup.set_active(SOC2, true).await;
    setup.adopt(&[SOC2]).await;
    let control = setup.control(CHANGE_APPROVAL).await;
    let policy = setup.policy("policy", "Change management policy").await;
    let (status, linked) = setup.link(&policy, "link", &[&control]).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let link = linked["links"][0]["id"].as_str().unwrap().to_owned();

    let reads = [
        REQUIRED.to_owned(),
        format!("{POLICIES}/{policy}/controls"),
        format!("/api/controls/{control}/policies"),
    ];
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for path in &reads {
        assert_eq!(
            call(&setup.app, path, None, None).await,
            (
                StatusCode::UNAUTHORIZED,
                json!({"error":"sign_in_required"})
            )
        );
    }
    let link_path = format!("{POLICIES}/{policy}/controls");
    let unlink_path = format!("{POLICIES}/{policy}/controls/{link}/unlink");
    for (member, cookie) in [
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("staff", &participant),
    ] {
        for path in &reads {
            assert_eq!(
                call(&setup.app, path, Some(cookie), None).await,
                wrong_role,
                "{member} {path}"
            );
        }
        let mut body = setup.actor(member, "denied");
        body["controlIds"] = json!([control]);
        assert_eq!(
            call(&setup.app, &link_path, Some(cookie), Some(body)).await,
            wrong_role
        );
        assert_eq!(
            call(
                &setup.app,
                &unlink_path,
                Some(cookie),
                Some(setup.actor(member, "denied"))
            )
            .await,
            wrong_role
        );
    }
    for path in &reads[1..] {
        assert_eq!(
            call(&setup.app, path, Some(&foreign), None).await,
            hidden,
            "{path}"
        );
    }
    let (status, empty) = call(&setup.app, REQUIRED, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(empty["required"].as_array().unwrap().is_empty());
    let foreign_actor =
        json!({"workspaceId":elsewhere,"memberId":"operator","requestId":"foreign"});
    let mut foreign_link = foreign_actor.clone();
    foreign_link["controlIds"] = json!([control]);
    assert_eq!(
        call(&setup.app, &link_path, Some(&foreign), Some(foreign_link)).await,
        hidden
    );
    assert_eq!(
        call(
            &setup.app,
            &unlink_path,
            Some(&foreign),
            Some(foreign_actor)
        )
        .await,
        hidden
    );
    let foreign_policy = {
        let (status, created) = call(
            &setup.app,
            POLICIES,
            Some(&foreign),
            Some(
                json!({"workspaceId":elsewhere,"memberId":"operator","requestId":"own",
                "title":"Northwind access policy","content":"Access is reviewed quarterly."}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        created["revision"]["policyId"].as_str().unwrap().to_owned()
    };
    let mut other_control =
        json!({"workspaceId":elsewhere,"memberId":"operator","requestId":"other-control"});
    other_control["controlIds"] = json!([control]);
    assert_eq!(
        call(
            &setup.app,
            &format!("{POLICIES}/{foreign_policy}/controls"),
            Some(&foreign),
            Some(other_control)
        )
        .await,
        hidden
    );

    let mut wrong_member = setup.actor("approver", "wrong-member");
    wrong_member["controlIds"] = json!([control]);
    assert_eq!(
        call(
            &setup.app,
            &link_path,
            Some(&setup.operator),
            Some(wrong_member)
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    for controls in [
        json!([]),
        json!([control, control]),
        json!(["0"]),
        json!(["x"]),
    ] {
        let mut invalid = setup.actor("operator", "invalid");
        invalid["controlIds"] = controls;
        assert_eq!(
            call(&setup.app, &link_path, Some(&setup.operator), Some(invalid)).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }
    let (status, page) = call(
        &setup.app,
        &format!("{REQUIRED}?after=x"),
        Some(&setup.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{page}");
    assert_eq!(setup.events("policy_control_linked").await, 1);
    assert_eq!(setup.events("policy_control_unlinked").await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_listed_policy_without_an_adopted_starter_control_is_shown_as_not_adopted() {
    let setup = setup().await;
    setup.set_active(SOC2, true).await;
    let listed: BTreeSet<&str> = catalogue::required_policies(SOC2.0, SOC2.1)
        .iter()
        .map(|item| item.starter_control.as_str())
        .collect();
    // The policy entries library version 2 added; a version 1 adopter has none of them.
    let added = [
        "risk-management-policy",
        "backup-policy",
        "change-management-policy",
        "logging-and-monitoring-policy",
        "business-continuity-policy",
        "supplier-security-policy",
        "data-protection-policy",
    ];
    let first: Vec<&str> = shipped()
        .entries
        .iter()
        .filter(|entry| {
            !entry.codes(SOC2.0, SOC2.1).is_empty() && !added.contains(&entry.id.as_str())
        })
        .map(|entry| entry.id.as_str())
        .collect();
    setup.adopt_entries(&[SOC2], &first, "adopt-v1").await;

    let page = setup.required_page().await;
    let rows = page["required"].as_array().unwrap();
    let not_adopted = page["notAdopted"].as_array().unwrap();
    let declined: Vec<&str> = listed
        .iter()
        .copied()
        .filter(|entry| added.contains(entry))
        .collect();
    assert_eq!(rows.len(), listed.len() - declined.len());
    let mut entries: Vec<&str> = not_adopted
        .iter()
        .map(|policy| policy["starterEntryId"].as_str().unwrap())
        .collect();
    entries.sort();
    assert_eq!(entries, declined);
    for policy in not_adopted {
        let entry = policy["starterEntryId"].as_str().unwrap();
        assert_eq!(needs(policy), ["aicpa-soc2-security:expected_by_auditors"]);
        assert_eq!(
            identifiers(&policy["requirements"], SOC2.0),
            listed_codes(SOC2, entry)
        );
    }

    setup.adopt_entries(&[SOC2], &declined, "adopt-v2").await;
    let page = setup.required_page().await;
    assert!(page["notAdopted"].as_array().unwrap().is_empty(), "{page}");
    assert_eq!(
        titles(page["required"].as_array().unwrap()),
        sorted(listed_controls(&[SOC2]))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_adoption_and_packs_never_reach_the_not_adopted_list() {
    let mine = setup().await;
    let other = setup().await;
    mine.set_active(SOC2, true).await;
    let listed: BTreeSet<&str> = catalogue::required_policies(SOC2.0, SOC2.1)
        .iter()
        .map(|item| item.starter_control.as_str())
        .collect();
    let shown = |page: &Value| -> BTreeSet<String> {
        page["notAdopted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|policy| policy["starterEntryId"].as_str().unwrap().to_owned())
            .collect()
    };
    let expected: BTreeSet<String> = listed.iter().map(|entry| (*entry).to_owned()).collect();
    let before = mine.required_page().await;
    assert_eq!(shown(&before), expected);

    // Another workspace activates more packs and adopts every starter control of them.
    other.set_active(SOC2, true).await;
    other.set_active(ISO, true).await;
    other.adopt(&[SOC2, ISO]).await;
    let theirs = other.required_page().await;
    assert!(
        theirs["notAdopted"].as_array().unwrap().is_empty(),
        "{theirs}"
    );
    assert!(!theirs["required"].as_array().unwrap().is_empty());

    // Its adoption does not remove an entry from this workspace's list, and its packs add no entry or need to it.
    let after = mine.required_page().await;
    assert_eq!(shown(&after), expected);
    assert_eq!(after, before);
    for policy in after["notAdopted"].as_array().unwrap() {
        assert!(
            policy["needs"]
                .as_array()
                .unwrap()
                .iter()
                .all(|need| need["framework"] == SOC2.0),
            "{policy}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rows_requirement_codes_are_its_needs_codes_from_the_pack_lists() {
    let setup = setup().await;
    setup.set_active(ISO, true).await;
    setup.adopt(&[ISO]).await;
    let access = entry_id("Access control rules");

    // A framework activated after adoption gives the row its list's codes with its need.
    setup.set_active(SOC2, true).await;
    let rows = setup.required().await;
    let row_of_access = row(&rows, "Access control rules");
    assert_eq!(
        needs(row_of_access),
        [
            "aicpa-soc2-security:expected_by_auditors",
            "iso-iec-27001:required_when_applicable"
        ]
    );
    assert_eq!(
        identifiers(&row_of_access["requirements"], SOC2.0),
        listed_codes(SOC2, access)
    );
    assert_eq!(
        identifiers(&row_of_access["requirements"], ISO.0),
        listed_codes(ISO, access)
    );

    // An excluded control loses the codes of the framework whose need it dropped.
    setup.exclude("Access control rules").await;
    let rows = setup.required().await;
    let row_of_access = row(&rows, "Access control rules");
    assert_eq!(
        needs(row_of_access),
        ["aicpa-soc2-security:expected_by_auditors"]
    );
    assert!(identifiers(&row_of_access["requirements"], ISO.0).is_empty());
    assert_eq!(
        identifiers(&row_of_access["requirements"], SOC2.0),
        listed_codes(SOC2, access)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_shipped_pack_file_imports_and_an_imported_pack_never_lists_policies() {
    let setup = setup().await;
    setup.set_active(SOC2, true).await;
    setup.adopt(&[SOC2]).await;
    setup.set_active(SOC2, false).await;
    let mut body = setup.actor("operator", "import");
    body["format"] = json!("json");
    body["content"] = json!(include_str!(
        "../../../framework-packs/aicpa-soc2-security-2017.json"
    ));
    let (status, imported) = call(
        &setup.app,
        "/api/framework-packs/imports",
        Some(&setup.operator),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["pack"]["framework"], SOC2.0);
    assert_eq!(imported["pack"]["active"], true);
    let page = setup.required_page().await;
    assert!(page["required"].as_array().unwrap().is_empty(), "{page}");
    assert!(page["notAdopted"].as_array().unwrap().is_empty(), "{page}");
}

/// Starter entry and title of each listed policy, by starter entry.
fn listed_titles(page: &Value) -> Vec<(String, String)> {
    let mut listed: Vec<(String, String)> = page["notAdopted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|policy| {
            (
                policy["starterEntryId"].as_str().unwrap().to_owned(),
                policy["title"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    listed.sort();
    listed
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn packs_without_policies_add_no_row_and_shared_rows_ignore_activation_order() {
    // Essential Eight lists no policy: the list stays empty with it active.
    let only = setup().await;
    only.set_active(ESSENTIAL_EIGHT, true).await;
    let page = only.required_page().await;
    assert!(page["required"].as_array().unwrap().is_empty(), "{page}");
    assert!(page["notAdopted"].as_array().unwrap().is_empty(), "{page}");
    // KVKK adds only its own three policies beside it.
    only.set_active(KVKK, true).await;
    let page = only.required_page().await;
    let entries: Vec<String> = listed_titles(&page)
        .into_iter()
        .map(|(entry, _)| entry)
        .collect();
    assert_eq!(
        entries,
        [
            "breach-notification",
            "data-storage-and-disposal-governance",
            "special-category-data-security"
        ],
        "{page}"
    );

    // The guide lists four policies on starter controls ISO/IEC 27001 lists too (acceptable-use,
    // access-control-rules, backup-policy, incident-response); each row reads the same whichever
    // pack the workspace activated first.
    let iso_first = setup().await;
    iso_first.set_active(ISO, true).await;
    iso_first.set_active(GUIDE, true).await;
    let guide_first = setup().await;
    guide_first.set_active(GUIDE, true).await;
    guide_first.set_active(ISO, true).await;
    let listed = listed_titles(&iso_first.required_page().await);
    assert_eq!(listed, listed_titles(&guide_first.required_page().await));
    let entries: BTreeSet<&str> = listed.iter().map(|(entry, _)| entry.as_str()).collect();
    assert_eq!(
        entries,
        listed_controls_ids(&[ISO, GUIDE]),
        "every policy of both packs is listed once"
    );
}

/// Starter entries that carry a policy one of `packs` lists.
fn listed_controls_ids(packs: &[(&str, &str)]) -> BTreeSet<&'static str> {
    packs
        .iter()
        .flat_map(|(framework, edition)| catalogue::required_policies(framework, edition))
        .map(|item| item.starter_control.as_str())
        .collect()
}
