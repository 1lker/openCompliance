//! Whether each public repository is one the operator approved to be public: pass, fail and
//! insufficient evidence, each replayed offline to the same outcome from the recorded inputs and
//! settings.

use open_compliance_connectors::test_settings::{Settings, Value as SettingValue};

use super::*;
use crate::{
    connector_contract::{CheckResult, portable},
    github_tests::visibility,
};

fn settings(names: Option<&[&str]>) -> Settings {
    let unset = Settings::defaults(visibility::PARAMETERS.parameters);
    match names {
        None => unset,
        Some(names) => unset.with(
            visibility::APPROVED_PUBLIC.key,
            SettingValue::Names {
                names: names.iter().map(|name| (*name).to_owned()).collect(),
            },
        ),
    }
}

fn shown_as(visibility: Option<&str>) -> RepositoryFacts {
    RepositoryFacts {
        visibility: visibility.map(str::to_owned),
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
}
