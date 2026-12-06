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

/// The outcome, checked to replay offline to the same outcome with the shipped judges.
fn decided(facts: Result<&RepositoryFacts, Gap>, settings: &Settings) -> Outcome {
    let result = judged(facts, settings);
    let replayed = portable::export("northwind", &result)
        .unwrap()
        .replay_judged(
            test_catalog::replayable_rules(),
            &test_catalog::replay_judges(),
        )
        .unwrap()
        .outcome;
    assert_eq!(replayed, result.outcome());
    result.outcome()
}

#[test]
fn a_repository_that_is_not_public_passes_whatever_the_list_holds() {
    for shown in ["private", "internal"] {
        for list in [None, Some(&[][..]), Some(&["northwind/other"][..])] {
            assert_eq!(
                decided(Ok(&shown_as(Some(shown))), &settings(list)),
                Outcome::Passed,
                "{shown} {list:?}"
            );
        }
    }
}

#[test]
fn a_public_repository_passes_on_the_list_fails_off_it_and_waits_while_it_is_unset() {
    let public = shown_as(Some("public"));
    assert_eq!(
        decided(Ok(&public), &settings(Some(&["Northwind/Website"]))),
        Outcome::Passed
    );
    // GitHub's names do not depend on case: a name GitHub shows in capitals is on the list.
    let capitals = RepositoryFacts {
        full_name: "Northwind/Website".to_owned(),
        ..shown_as(Some("public"))
    };
    assert_eq!(
        decided(Ok(&capitals), &settings(Some(&["northwind/website"]))),
        Outcome::Passed
    );
    assert_eq!(
        decided(Ok(&public), &settings(Some(&["northwind/other"]))),
        Outcome::Failed
    );
    // A list confirmed empty is a set value: no repository is approved to be public.
    assert_eq!(decided(Ok(&public), &settings(Some(&[]))), Outcome::Failed);
    let waiting = judged(Ok(&public), &settings(None));
    assert_eq!(waiting.outcome(), Outcome::InsufficientEvidence);
    assert!(waiting.observations().iter().any(|fact| {
        fact.key == "setting-missing" && fact.detail.contains(visibility::APPROVED_PUBLIC.label)
    }));
    assert_eq!(
        decided(Ok(&public), &settings(None)),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn a_visibility_github_did_not_show_is_insufficient() {
    let list = settings(Some(&["northwind/website"]));
    assert_eq!(
        decided(Ok(&shown_as(None)), &list),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        decided(Err(Gap::because(CoverageReason::SourceUnavailable)), &list),
        Outcome::InsufficientEvidence
    );
    // GitHub's `private` flag stands in for a missing `visibility`.
    assert_eq!(
        visibility::shown(&json!({"private": false})).as_deref(),
        Some("public")
    );
    assert_eq!(
        visibility::shown(&json!({"visibility": "internal", "private": true})).as_deref(),
        Some("internal")
    );
    assert_eq!(visibility::shown(&json!({})), None);
}

#[test]
fn the_list_takes_only_repository_full_names_and_has_no_default() {
    let parameter = visibility::APPROVED_PUBLIC;
    assert!(parameter.default.is_none());
    let names = |names: &[&str]| SettingValue::Names {
        names: names.iter().map(|name| (*name).to_owned()).collect(),
    };
    assert!(parameter.accepts(&names(&["northwind/website", "a-b/c.d_e"])));
    assert!(!parameter.accepts(&names(&["website"])));
    assert!(!parameter.accepts(&names(&["north wind/website"])));
    assert!(!parameter.accepts(&names(&["a/b/c"])));
    // GitHub's lengths: an owner of at most 39 characters, a repository name of at most 100.
    let owner = "o".repeat(39);
    let name = "r".repeat(100);
    assert!(parameter.accepts(&names(&[&format!("{owner}/{name}")])));
    assert!(!parameter.accepts(&names(&[&format!("{owner}o/{name}")])));
    assert!(!parameter.accepts(&names(&[&format!("{owner}/{name}r")])));
    // Neither part may be `.` or `..`.
    for dotted in ["./..", "northwind/..", "../website", "northwind/."] {
        assert!(!parameter.accepts(&names(&[dotted])), "{dotted}");
    }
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

#[test]
fn a_public_repository_is_judged_by_the_name_github_shows_now() {
    let decided_as = |live: &str, stored: &str, approved: &[&str]| {
        let now = chrono::Utc::now();
        let facts = RepositoryFacts {
            full_name: live.to_owned(),
            ..shown_as(Some("public"))
        };
        let result = visibility::result(
            "northwind",
            Target {
                id: REPOSITORY.to_string(),
                name: stored.to_owned(),
            },
            Ok(&facts),
            &settings(Some(approved)),
            now,
            now,
        );
        let replayed = portable::export("northwind", &result)
            .unwrap()
            .replay_judged(
                test_catalog::replayable_rules(),
                &test_catalog::replay_judges(),
            )
            .unwrap()
            .outcome;
        assert_eq!(replayed, result.outcome());
        result.outcome()
    };
    // Renamed from the approved name: the new name is not approved.
    assert_eq!(
        decided_as(
            "northwind/internal-tools",
            "northwind/website",
            &["northwind/website"]
        ),
        Outcome::Failed
    );
    // Renamed to the approved name: approved, whatever the name stored at selection.
    assert_eq!(
        decided_as("northwind/docs", "northwind/legacy", &["northwind/docs"]),
        Outcome::Passed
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
