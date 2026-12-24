use super::*;
use crate::control_register::evidence_schedule::job;
use crate::control_register::starter_controls::library::{self, Library};
use crate::framework_packs::catalogue;
use std::collections::BTreeSet;

const POLICIES: &str = "/api/program/policies";
const REQUIRED: &str = "/api/program/policies/required";
const PACKS: &str = "/api/framework-packs/shipped";
const SOC2: (&str, &str) = ("aicpa-soc2-security", "2017");
const ISO: (&str, &str) = ("iso-iec-27001", "2022");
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

    /// The item that asks for a policy rests on the approved policy made from its template, until a
    /// member ends that link or the policy is retired.
    async fn published_policy_stands_behind_its_item(&self, control: &str) {
        const ITEM: &str = "access-control-rules/access-control-policy";
        let items = format!("/api/controls/{control}/evidence-items");
        let item = async || {
            let (status, page) = call(&self.app, &items, Some(&self.operator), None).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            let found = page["items"].as_array().unwrap().iter();
            found
                .into_iter()
                .find(|item| item["libraryItemId"] == ITEM)
                .unwrap()
                .clone()
        };
        let post = async |path: String, request: &str, extra: Value| {
            let mut body = self.actor("operator", request);
            for (key, value) in extra.as_object().unwrap() {
                body[key] = value.clone();
            }
            let (status, answer) = call(&self.app, &path, Some(&self.operator), Some(body)).await;
            assert!(status.is_success(), "{path} {answer}");
            answer
        };
        let created = post(
            POLICIES.to_owned(),
            "from-template",
            json!({"title": "Access control policy", "content": "Access follows the role.",
                   "template": {"id": "access-control-policy", "version": 1}}),
        )
        .await;
        let policy = created["revision"]["policyId"].as_str().unwrap().to_owned();
        assert_eq!(item().await["state"], "missing", "a draft is no evidence");
        post(
            format!("{POLICIES}/{policy}/revisions/1/review"),
            "approve",
            json!({"decision": "approved", "reason": "Ready.", "singleOperator": true}),
        )
        .await;
        post(
            format!("{POLICIES}/{policy}/revisions/1/publish"),
            "publish",
            json!({}),
        )
        .await;
        let matched = item().await;
        assert_eq!(matched["state"], "current", "{matched}");
        assert_eq!(matched["records"][0]["policyId"], policy.as_str());
        assert_eq!(matched["records"][0]["inForce"]["version"], 1);
        assert!(matched["records"][0]["linkedBy"].is_null());

        let base = format!("{items}/{}/records", matched["id"].as_str().unwrap());
        let unlink = |item: &Value| {
            format!(
                "{base}/{}/unlink",
                item["records"][0]["linkId"].as_str().unwrap()
            )
        };
        let ended = post(unlink(&matched), "end-match", json!({})).await;
        assert_eq!(ended["item"]["state"], "missing", "{ended}");
        let removed = "/api/workspace/activity?kind=control_evidence_removed";
        let (_, activity) = call(&self.app, removed, Some(&self.operator), None).await;
        let evidence = &activity["events"][0]["removedEvidence"];
        assert_eq!(evidence["title"], "Access control policy", "{activity}");
        assert!(evidence["linkedBy"].is_null(), "{activity}");
        let choice = json!({"kind": "policy", "policyId": policy});
        let linked = post(base.clone(), "confirm", choice).await;
        assert_eq!(linked["item"]["state"], "current", "{linked}");

        self.recurring_period_still_asks_for_its_record(control)
            .await;

        post(format!("{POLICIES}/{policy}/retire"), "retire", json!({})).await;
        let retired = item().await;
        assert_eq!(retired["state"], "missing", "{retired}");
        assert!(retired["records"][0]["inForce"].is_null(), "{retired}");
    }

    /// The approved policy behind an item of `control` covers no period once the control asks for
    /// recurring evidence: the period is open and its request is made and stays open.
    async fn recurring_period_still_asks_for_its_record(&self, control: &str) {
        let updated = sqlx::query(
            "UPDATE program_controls SET evidence_cadence='periodic_manual',evidence_interval='monthly',
                    created_at=statement_timestamp()-interval '1 year'
             WHERE workspace_id=$1 AND id=$2::bigint",
        )
        .bind(&self.workspace)
        .bind(control)
        .execute(&self.pool)
        .await
        .unwrap();
        assert_eq!(updated.rows_affected(), 1);
        job::run_for(&self.pool, None, Some(&self.workspace))
            .await
            .unwrap();
        let path = format!("/api/controls/{control}/evidence-periods");
        let (_, page) = call(&self.app, &path, Some(&self.operator), None).await;
        let period = &page["periods"][0];
        assert_eq!(period["state"], "open", "{page}");
        assert_eq!(period["evidenceCount"], 0, "{page}");
        assert_eq!(period["request"]["covered"], false, "{page}");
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

    async fn required_page(&self) -> Value {
        let (status, page) = call(&self.app, REQUIRED, Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page["nextAfter"].is_null());
        page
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
    setup.published_policy_stands_behind_its_item(&rules).await;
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
