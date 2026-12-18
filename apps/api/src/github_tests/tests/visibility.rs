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
