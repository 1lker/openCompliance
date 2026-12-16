//! Whether each public repository is one the operator approved to be public: pass, fail and
//! insufficient evidence, each replayed offline to the same outcome from the recorded inputs and
//! settings.

use open_compliance_connectors::test_settings::{Settings, Value as SettingValue};

use super::*;
use crate::{
    connector_contract::{CheckResult, portable},
    github_tests::visibility,
};

/// The settings a run records with `names` saved as the approved list: in the one form a change
/// stores it, so a name typed in another case is saved in lower case.
fn settings(names: Option<&[&str]>) -> Settings {
    let unset = Settings::defaults(visibility::PARAMETERS.parameters);
    match names {
        None => unset,
        Some(names) => unset.with(
            visibility::APPROVED_PUBLIC.key,
            visibility::APPROVED_PUBLIC.normalized(SettingValue::Names {
                names: names.iter().map(|name| (*name).to_owned()).collect(),
            }),
        ),
    }
}

fn shown_as(visibility: Option<&str>) -> RepositoryFacts {
    RepositoryFacts {
        visibility: visibility.map(str::to_owned),
        full_name: "northwind/website".to_owned(),
        ..facts(Ok(None), Ok(Vec::new()))
    }
}

fn judged(facts: Result<&RepositoryFacts, Gap>, settings: &Settings) -> CheckResult {
    let now = chrono::Utc::now();
    visibility::result(
        "northwind",
        Target {
            id: REPOSITORY.to_string(),
            name: "northwind/website".to_owned(),
        },
        facts,
        settings,
        now,
        now,
    )
}

#[test]
fn a_visibility_github_does_not_document_or_its_private_flag_contradicts_is_not_shown() {
    for described in [
        json!({"visibility": "", "private": false}),
        json!({"visibility": "PUBLIC", "private": false}),
        json!({"visibility": "Private", "private": true}),
        json!({"visibility": "unexpected", "private": false}),
        json!({"visibility": "public", "private": true}),
        json!({"visibility": "private", "private": false}),
        json!({"visibility": "internal", "private": false}),
        json!({"visibility": true}),
    ] {
        assert_eq!(visibility::shown(&described), None, "{described}");
    }
    // Absent or null, the `private` flag stands in.
    assert_eq!(
        visibility::shown(&json!({"visibility": null, "private": false})).as_deref(),
        Some("public")
    );
    assert_eq!(
        visibility::shown(&json!({"visibility": null, "private": true})).as_deref(),
        Some("private")
    );
    // A value outside GitHub's three is never a pass.
    let list = settings(Some(&["northwind/other"]));
    for shown in ["", "PUBLIC", "unexpected"] {
        assert_eq!(
            judged(Ok(&shown_as(Some(shown))), &list).outcome(),
            Outcome::InsufficientEvidence,
            "{shown}"
        );
    }
}

#[test]
fn replay_refuses_a_judged_visibility_or_name_github_does_not_show() {
    let replay = |judged: Value| {
        (visibility::JUDGE.judge)(&portable::Judged {
            settings: settings(Some(&["northwind/website"])),
            judged: &judged,
            finished_at: chrono::Utc::now(),
        })
    };
    assert_eq!(
        replay(json!({"repository": "northwind/website", "visibility": "public"})),
        Some(Outcome::Passed)
    );
    assert_eq!(
        replay(json!({"repository": "northwind/website", "visibility": null})),
        Some(Outcome::InsufficientEvidence)
    );
    for invalid in [
        json!({"repository": "northwind/website", "visibility": "unexpected"}),
        json!({"repository": "northwind/website", "visibility": ""}),
        json!({"repository": "northwind/website", "visibility": "PUBLIC"}),
        json!({"repository": "", "visibility": "public"}),
        json!({"repository": "northwind/..", "visibility": "public"}),
    ] {
        assert_eq!(replay(invalid.clone()), None, "{invalid}");
    }
    // Recorded settings without the approved list are refused.
    assert_eq!(
        (visibility::JUDGE.judge)(&portable::Judged {
            settings: Settings::new(Vec::new()),
            judged: &json!({"repository": "northwind/website", "visibility": "public"}),
            finished_at: chrono::Utc::now(),
        }),
        None
    );
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_judges_a_public_repository_by_its_current_name_with_the_list_set_on_the_test_page()
{
    use super::alerts::{latest_check, replay_export};

    let rule = crate::github_tests::rules::REPOSITORY_VISIBILITY.id;
    let source = Synthetic::new(&EVERY);
    // Public, and renamed on GitHub since it was selected as northwind/payments-api.
    source.with(|github| {
        github.visibility = "public";
        github.renamed = Some("website");
    });
    let test = &harness(&source).await;
    let run = || async move {
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        outcome_by_rule(&report["repositories"][0])[rule].clone()
    };
    let set = |change: Value| async move {
        let (status, body) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            &format!("/api/test-catalog/{rule}/settings/approved_public_repositories"),
            Some(change),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };
    let names =
        |names: &[&str]| json!({"state": "operator", "value": {"kind": "names", "names": names}});
    // Unset: a public repository waits for the list.
    assert_eq!(run().await, "insufficient_evidence");
    // Confirmed none: no repository is approved to be public.
    set(json!({"state": "none"})).await;
    assert_eq!(run().await, "failed");
    // Only the name stored at selection is approved, not the one GitHub shows now.
    set(names(&["northwind/payments-api"])).await;
    assert_eq!(run().await, "failed");
    let failed = latest_check(test, rule).await;
    set(names(&["Northwind/Website"])).await;
    assert_eq!(run().await, "passed");
    let passed = latest_check(test, rule).await;
    // A later change leaves each recorded verdict as it was judged.
    set(json!({"state": "cleared"})).await;
    assert_eq!(replay_export(test, &failed).await.outcome, Outcome::Failed);
    assert_eq!(replay_export(test, &passed).await.outcome, Outcome::Passed);
    test.server.abort();
}
