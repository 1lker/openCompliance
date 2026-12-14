//! Whether every GitHub organization owner is on the operator's approved owner list: pass, fail,
//! case-insensitive matching and normalization, insufficient evidence (unset list, empty/invalid
//! listing, missing `members` permission, rejected credentials, incomplete paging, rate limit),
//! export size bounds, and offline replay from recorded inputs and settings.

use open_compliance_connectors::test_settings::{
    Kind, Setting, Settings, State, Value as SettingValue,
};
use open_compliance_core::canonical_json::hex_lower;
use open_compliance_google_workspace::portable::{MAX_BYTES, digest as portable_digest};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    connector_contract::{CheckResult, portable, store},
    github_tests::owners,
};

const WORKSPACE: &str = "northwind";

/// The settings a run records with `names` saved as the approved owners list, normalized in the
/// one form a change stores it.
fn settings(names: Option<&[&str]>) -> Settings {
    let unset = Settings::defaults(owners::PARAMETERS.parameters);
    match names {
        None => unset,
        Some(names) => unset.with(
            owners::APPROVED_OWNERS.key,
            owners::APPROVED_OWNERS.normalized(SettingValue::Names {
                names: names.iter().map(|name| (*name).to_owned()).collect(),
            }),
        ),
    }
}

fn org_target() -> Target {
    Target {
        id: "9001".to_owned(),
        name: "northwind".to_owned(),
    }
}

fn judged(listed: &Result<Vec<Account>, Gap>, settings: &Settings) -> CheckResult {
    let now = chrono::Utc::now();
    owners::result(WORKSPACE, org_target(), listed, settings, now, now)
}

/// The exported record of `result`, replayed offline with the shipped rules and judges.
fn replayed(result: &CheckResult) -> Outcome {
    portable::export(WORKSPACE, result)
        .unwrap()
        .replay_judged(
            test_catalog::replayable_rules(),
            &test_catalog::replay_judges(),
        )
        .unwrap()
        .outcome
}

fn edited(result: &CheckResult, edit: impl FnOnce(&mut Value)) -> portable::Bundle {
    let mut bundle = portable::export(WORKSPACE, result).unwrap();
    edit(&mut bundle.record);
    bundle.record.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&bundle.record).unwrap());
    bundle.check_id = format!(
        "{}-{}",
        rules::ORGANIZATION_OWNERS.check_prefix,
        hex_lower(digest)
    );
    bundle
}

fn assert_exports_and_replays(result: &CheckResult, expected: Outcome) -> portable::Bundle {
    assert_eq!(result.outcome(), expected);
    assert!(portable::fits(WORKSPACE, result));
    let bundle = portable::export(WORKSPACE, result).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(
        bytes.len() <= MAX_BYTES,
        "export size {} exceeds MAX_BYTES ({MAX_BYTES})",
        bytes.len()
    );
    let digest = portable_digest(&bytes);
    let verified = portable::verify_judged(
        bytes.as_slice(),
        &digest,
        test_catalog::replayable_rules(),
        &test_catalog::replay_judges(),
    )
    .unwrap();
    assert_eq!(verified.outcome, expected);
    for forged_outcome in [
        Outcome::Passed,
        Outcome::Failed,
        Outcome::InsufficientEvidence,
    ] {
        if forged_outcome == expected {
            continue;
        }
        let forged = edited(result, |doc| {
            doc["outcome"] = json!(forged_outcome.as_str());
        });
        assert!(
            forged
                .replay_judged(
                    test_catalog::replayable_rules(),
                    &test_catalog::replay_judges(),
                )
                .is_err(),
            "forged outcome {forged_outcome:?} should fail replay when expected is {expected:?}"
        );
    }
    bundle
}

/// The outcome of `owners::result`, verified to replay offline to the same outcome and to never
/// emit `CoverageReason::UnconfirmedRoster`.
fn decided(listed: &Result<Vec<Account>, Gap>, settings: &Settings) -> Outcome {
    let result = judged(listed, settings);
    assert!(
        !result
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster),
        "GitHub settings tests must not emit UnconfirmedRoster: {:?}",
        result.collection().coverage
    );
    assert_eq!(replayed(&result), result.outcome());
    result.outcome()
}

#[test]
fn approved_owners_pass_and_unapproved_owners_fail_naming_each() {
    let listed = Ok(vec![account(1, "priya-shah"), account(2, "tomas-berg")]);

    // Every owner is on the approved list (extra approved names not currently owners still pass).
    let passed = judged(
        &listed,
        &settings(Some(&["priya-shah", "tomas-berg", "amara-okafor"])),
    );
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(
        passed.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(replayed(&passed), Outcome::Passed);
    // The concealed-members caveat is recorded in the listing observation.
    assert!(
        passed
            .observations()
            .iter()
            .any(|fact| fact.key == "owners-listing"
                && fact.detail.to_ascii_lowercase().contains("concealed"))
    );

    // One unapproved owner fails and names its login and ID.
    let failed = judged(&listed, &settings(Some(&["priya-shah"])));
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(replayed(&failed), Outcome::Failed);
    assert!(failed.observations().iter().any(|fact| {
        fact.key == "unapproved-owner-2"
            && fact.detail.contains("tomas-berg")
            && fact.detail.contains("2")
    }));
    assert!(
        !failed
            .observations()
            .iter()
            .any(|fact| fact.key == "unapproved-owner-1")
    );

    // Explicitly confirming an empty approved list (`State::None`) fails when any owner exists.
    let none_approved = settings(Some(&[]));
    assert_eq!(
        none_approved
            .get(owners::APPROVED_OWNERS.key)
            .unwrap()
            .state,
        State::None
    );
    let failed_none = judged(&listed, &none_approved);
    assert_eq!(failed_none.outcome(), Outcome::Failed);
    assert_eq!(replayed(&failed_none), Outcome::Failed);
    assert!(
        failed_none
            .observations()
            .iter()
            .any(|fact| fact.key == "unapproved-owner-1" && fact.detail.contains("priya-shah"))
    );
    assert!(
        failed_none
            .observations()
            .iter()
            .any(|fact| fact.key == "unapproved-owner-2" && fact.detail.contains("tomas-berg"))
    );
}

#[test]
fn case_insensitive_matching_normalization_and_page_deduplication_work() {
    // Normalization trims, lowercases, deduplicates and sorts operator values.
    let normalized = owners::APPROVED_OWNERS.normalized(SettingValue::Names {
        names: vec![
            "  Priya-Shah  ".to_owned(),
            "PRIYA-SHAH".to_owned(),
            "Tomas-Berg".to_owned(),
            "a".to_owned(),
            "Alice_Northwind".to_owned(),
        ],
    });
    assert_eq!(
        normalized,
        SettingValue::Names {
            names: vec![
                "a".to_owned(),
                "alice_northwind".to_owned(),
                "priya-shah".to_owned(),
                "tomas-berg".to_owned(),
            ],
        }
    );

    let approved = settings(Some(&[
        "  Priya-Shah ",
        "PRIYA-SHAH",
        "tomas-berg",
        "a",
        "alice_northwind",
    ]));
    // Mixed-case logins (including 1-char and EMU underscore) match case-insensitively.
    let mixed = Ok(vec![
        account(1, "PRIYA-SHAH"),
        account(2, "  Tomas-Berg "),
        account(3, "A"),
        account(4, "Alice_Northwind"),
    ]);
    assert_eq!(decided(&mixed, &approved), Outcome::Passed);

    // Same account shifted across pages (duplicate ID, even with a changed login): first answer
    // stands, counted once, unique observation keys.
    let shifted = Ok(vec![
        account(1, "Priya-Shah"),
        account(1, "priya-renamed"),
        account(2, "tomas-berg"),
        account(2, "tomas-berg"),
    ]);
    let deduped = judged(&shifted, &approved);
    assert_eq!(deduped.outcome(), Outcome::Passed);
    assert_eq!(replayed(&deduped), Outcome::Passed);
    let keys: BTreeSet<&str> = deduped
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    assert_eq!(keys.len(), deduped.observations().len());
}

#[test]
fn approved_owners_parameter_validates_github_usernames_and_has_no_default() {
    let parameter = owners::APPROVED_OWNERS;
    assert_eq!(parameter.kind, Kind::Names);
    assert!(parameter.default.is_none());
    assert!(parameter.ignore_case);

    let names = |values: &[&str]| SettingValue::Names {
        names: values.iter().map(|value| (*value).to_owned()).collect(),
    };
    let longest = "a".repeat(39);
    let too_long = "a".repeat(40);
    assert!(parameter.accepts(&names(&[
        "a",
        "1",
        "priya-shah",
        "Priya-Shah",
        "alice_northwind",
        "mona-cat_octo",
        "octo_admin",
        "2abvd19d_admin",
        "  octocat  ",
        &longest,
    ])));
    for invalid in [
        "",
        "   ",
        &too_long,
        "-alice",
        "alice-",
        "_alice",
        "alice_",
        "alice--bob",
        "-alice_octo",
        "alice--bob_octo",
        "alice__northwind",
        "alice_a_b",
        "alice-_northwind",
        "alice_-northwind",
        "alice_octo-1",
        "-",
        "_",
        "@octocat",
        "northwind/repo",
        "alice@example.com",
        "alice bob",
        "alice.smith",
        "alice\u{0000}",
    ] {
        assert!(!parameter.accepts(&names(&[invalid])), "{invalid:?}");
    }

    // Registered in the shipped test catalog with its parameter and offline replay judge.
    let rule = rules::ORGANIZATION_OWNERS;
    let params = test_catalog::parameters(rule.id).expect("owners rule has parameters");
    assert_eq!(params.parameters.len(), 1);
    assert_eq!(params.parameters[0].key, owners::APPROVED_OWNERS.key);
    assert!(params.parameters[0].default.is_none());
    assert!(
        test_catalog::replay_judges()
            .iter()
            .any(|judge| judge.rule_id == rule.id && judge.rule_version == rule.version)
    );
}

#[test]
fn unset_setting_and_empty_or_invalid_owner_listings_are_insufficient_evidence() {
    let listed = Ok(vec![account(1, "priya-shah")]);

    // Unset approved list: insufficient evidence, setting_not_set coverage reason, names the setting.
    let waiting = judged(&listed, &settings(None));
    assert_eq!(waiting.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        waiting.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        waiting.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(waiting.observations().iter().any(|fact| {
        fact.key == "setting-missing" && fact.detail.contains(owners::APPROVED_OWNERS.label)
    }));
    assert_eq!(replayed(&waiting), Outcome::InsufficientEvidence);

    // Empty owner listing (0 owners) NEVER passes under any setting state.
    let empty: Result<Vec<Account>, Gap> = Ok(Vec::new());
    for list in [None, Some(&[][..]), Some(&["priya-shah"][..])] {
        let result = judged(&empty, &settings(list));
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "0 owners with {list:?}"
        );
        assert_eq!(
            result.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "0 owners with {list:?}"
        );
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }

    // Malformed or inconsistent GitHub owner records are unreadable (never pass).
    let approved = settings(Some(&["priya-shah"]));
    for bad in [
        vec![account(0, "priya-shah")],
        vec![account(1, "")],
        vec![account(1, "   ")],
        vec![account(1, "_alice")],
        vec![account(1, "alice_")],
        vec![account(1, "alice--bob")],
        vec![account(1, "northwind/repo")],
        vec![account(1, "@priya-shah")],
        vec![account(1, "priya-shah"), account(2, "PRIYA-SHAH")],
    ] {
        let result = judged(&Ok(bad.clone()), &approved);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{bad:?}");
        assert_eq!(
            result.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "{bad:?}"
        );
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn missing_permission_auth_error_rate_limit_and_paging_gaps_are_classified_and_never_pass() {
    let approved = settings(Some(&["priya-shah"]));

    // Missing `members` permission on the installation: names `members` in observations.
    let missing = judged(&Err(Gap::missing(MEMBERS)), &approved);
    assert_eq!(missing.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        missing.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(missing.observations().iter().any(|fact| {
        fact.key == format!("{}{MEMBERS}", run::MISSING_PERMISSION_KEY) && fact.detail == MEMBERS
    }));
    assert_eq!(replayed(&missing), Outcome::InsufficientEvidence);

    // Expired/revoked credential (HTTP 401): SourceUnavailable, NEVER MissingPermission.
    let auth = judged(&Err(Gap::authentication()), &approved);
    assert_eq!(auth.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        auth.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !auth
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY))
    );
    assert_eq!(replayed(&auth), Outcome::InsufficientEvidence);

    // Other transport / refusal / rate-limit / paging failures never pass and never emit
    // missing-permission-members when the app permission itself was not marked missing.
    for reason in [
        CoverageReason::MissingPermission,
        CoverageReason::RateLimit,
        CoverageReason::PaginationGap,
        CoverageReason::SourceUnavailable,
    ] {
        let result = judged(&Err(Gap::because(reason)), &approved);
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{reason:?}"
        );
        assert_eq!(result.collection().coverage.reasons(), &[reason]);
        assert!(
            !result
                .observations()
                .iter()
                .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY))
        );
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn offline_replay_refuses_impossible_counts_unnormalized_inputs_and_non_conforming_settings() {
    let now = chrono::Utc::now();
    let replay_with = |settings: Settings, judged: Value| {
        (owners::JUDGE.judge)(&portable::Judged {
            settings,
            judged: &judged,
            finished_at: now,
        })
    };
    let approved = settings(Some(&["priya-shah"]));

    // Valid inputs replay cleanly.
    assert_eq!(
        replay_with(
            approved.clone(),
            json!({"listed": true, "listedCount": 1, "owners": ["priya-shah"]})
        ),
        Some(Outcome::Passed)
    );
    assert_eq!(
        replay_with(
            approved.clone(),
            json!({"listed": true, "listedCount": 2, "owners": ["priya-shah", "tomas-berg"]})
        ),
        Some(Outcome::Failed)
    );
    assert_eq!(
        replay_with(
            approved.clone(),
            json!({"listed": true, "listedCount": 0, "owners": []})
        ),
        Some(Outcome::InsufficientEvidence)
    );
    assert_eq!(
        replay_with(
            approved.clone(),
            json!({"listed": false, "listedCount": 0, "owners": []})
        ),
        Some(Outcome::InsufficientEvidence)
    );
    assert_eq!(
        replay_with(
            settings(None),
            json!({"listed": true, "listedCount": 1, "owners": ["priya-shah"]})
        ),
        Some(Outcome::InsufficientEvidence)
    );
    assert_eq!(
        replay_with(
            settings(None),
            json!({"listed": true, "listedCount": 3, "owners": ["priya-shah"], "omittedUnset": 2})
        ),
        Some(Outcome::InsufficientEvidence)
    );

    // Impossible counts, arithmetic overflow, unnormalized/unsorted/duplicate logins, and unknown
    // fields are all refused (`None`).
    for invalid in [
        json!({"listed": false, "listedCount": 1, "owners": []}),
        json!({"listed": false, "listedCount": 0, "owners": ["priya-shah"]}),
        json!({"listed": false, "listedCount": 0, "owners": [], "omittedUnapproved": 1}),
        json!({"listed": false, "listedCount": 0, "owners": [], "omittedUnset": 1}),
        json!({"listed": true, "listedCount": 2, "owners": ["priya-shah"]}),
        json!({"listed": true, "listedCount": 0, "owners": ["priya-shah"]}),
        json!({"listed": true, "listedCount": usize::MAX, "owners": ["priya-shah", "tomas-berg"], "omittedUnapproved": usize::MAX}),
        json!({"listed": true, "listedCount": 1, "owners": [], "omittedUnapproved": 1}),
        json!({"listed": true, "listedCount": 2, "owners": ["priya-shah"], "omittedUnapproved": 1}),
        json!({"listed": true, "listedCount": 2, "owners": ["priya-shah"], "omittedUnset": 1}),
        json!({"listed": true, "listedCount": 3, "owners": ["tomas-berg"], "omittedUnapproved": 1, "omittedUnset": 1}),
        json!({"listed": true, "listedCount": 1, "owners": ["Priya-Shah"]}),
        json!({"listed": true, "listedCount": 1, "owners": [" priya-shah "]}),
        json!({"listed": true, "listedCount": 1, "owners": ["_alice"]}),
        json!({"listed": true, "listedCount": 1, "owners": ["alice_"]}),
        json!({"listed": true, "listedCount": 1, "owners": ["alice--bob"]}),
        json!({"listed": true, "listedCount": 1, "owners": ["bad/login"]}),
        json!({"listed": true, "listedCount": 1, "owners": [""]}),
        json!({"listed": true, "listedCount": 2, "owners": ["priya-shah", "priya-shah"]}),
        json!({"listed": true, "listedCount": 2, "owners": ["tomas-berg", "priya-shah"]}),
        json!({"listed": true, "listedCount": 1, "owners": ["priya-shah"], "extra": true}),
    ] {
        assert_eq!(
            replay_with(approved.clone(), invalid.clone()),
            None,
            "{invalid}"
        );
    }

    // `omittedUnapproved > 0`, empty `owners` with `omittedUnset > 0`, both omitted fields > 0,
    // or overflow while `approved_owners` is unset are refused.
    for invalid_unset in [
        json!({"listed": true, "listedCount": 2, "owners": ["tomas-berg"], "omittedUnapproved": 1}),
        json!({"listed": true, "listedCount": 1, "owners": [], "omittedUnset": 1}),
        json!({"listed": true, "listedCount": 3, "owners": ["tomas-berg"], "omittedUnapproved": 1, "omittedUnset": 1}),
        json!({"listed": true, "listedCount": usize::MAX, "owners": ["tomas-berg"], "omittedUnset": usize::MAX}),
        json!({"listed": true, "listedCount": 2, "owners": ["tomas-berg"], "omittedUnset": 2}),
    ] {
        assert_eq!(
            replay_with(settings(None), invalid_unset.clone()),
            None,
            "{invalid_unset}"
        );
    }

    // `omittedUnset > 0` is also refused when `approved_owners` is confirmed empty (`State::None`).
    assert_eq!(
        replay_with(
            settings(Some(&[])),
            json!({"listed": true, "listedCount": 2, "owners": ["tomas-berg"], "omittedUnset": 1})
        ),
        None
    );

    // Untrimmed records omit `omittedUnapproved` and `omittedUnset`.
    let small = judged(&Ok(vec![account(1, "priya-shah")]), &approved);
    let small_bundle = portable::export(WORKSPACE, &small).unwrap();
    assert!(
        small_bundle.record["judged"]
            .get("omittedUnapproved")
            .is_none()
    );
    assert!(small_bundle.record["judged"].get("omittedUnset").is_none());

    // Non-conforming recorded settings are refused: missing setting, wrong label, unnormalized
    // uppercase operator name, or empty `Operator` list instead of `State::None`.
    let valid_judged = json!({"listed": true, "listedCount": 1, "owners": ["priya-shah"]});
    for bad_settings in [
        Settings::new(Vec::new()),
        Settings::new(vec![Setting {
            key: owners::APPROVED_OWNERS.key.to_owned(),
            label: "Wrong label".to_owned(),
            state: State::None,
        }]),
        Settings::new(vec![Setting {
            key: owners::APPROVED_OWNERS.key.to_owned(),
            label: owners::APPROVED_OWNERS.label.to_owned(),
            state: State::Operator {
                value: SettingValue::Names {
                    names: vec!["Priya-Shah".to_owned()],
                },
            },
        }]),
        Settings::new(vec![Setting {
            key: owners::APPROVED_OWNERS.key.to_owned(),
            label: owners::APPROVED_OWNERS.label.to_owned(),
            state: State::Operator {
                value: SettingValue::Names { names: Vec::new() },
            },
        }]),
    ] {
        assert_eq!(
            replay_with(bad_settings.clone(), valid_judged.clone()),
            None,
            "{bad_settings:?}"
        );
    }

    // Without a judge registered for the rule, a judged owners bundle does not replay.
    let result = judged(&Ok(vec![account(1, "priya-shah")]), &approved);
    let bundle = portable::export(WORKSPACE, &result).unwrap();
    assert!(bundle.replay(test_catalog::replayable_rules()).is_err());
}

#[test]
fn large_unapproved_owner_list_fits_portable_export_and_prioritizes_unapproved_owners() {
    let approved = settings(Some(&["approved-a", "approved-b"]));
    let mut accounts = vec![account(1, "approved-a"), account(2, "approved-b")];
    for id in 10..510u64 {
        accounts.push(account(id, &format!("unapproved-{id:04}")));
    }
    let result = judged(&Ok(accounts), &approved);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &result));
    let bundle = portable::export(WORKSPACE, &result).unwrap();
    assert!(serde_json::to_vec(&bundle).unwrap().len() <= MAX_BYTES);
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.key == "owners-not-listed")
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with("unapproved-owner-"))
    );
    assert!(
        !result
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with("approved-owner-"))
    );
    assert_eq!(replayed(&result), Outcome::Failed);

    // Even an extreme oversized owner list (2,000 wide 38-char logins ≈ 82 KiB > MAX_BYTES) stays
    // under MAX_BYTES, STILL lists `unapproved-owner-*` observations (never starved to 0), and
    // replays offline to Failed.
    let mut huge = vec![account(1, "approved-a")];
    for id in 10..2010u64 {
        huge.push(account(
            id,
            &format!("owner-account-export-padding-000-{id:05}"),
        ));
    }
    let result = judged(&Ok(huge), &approved);
    let huge_bundle = assert_exports_and_replays(&result, Outcome::Failed);
    let listed_unapproved = result
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("unapproved-owner-"))
        .count();
    assert!(
        listed_unapproved > 0,
        "large unapproved owner listing must still list unapproved-owner-* observations"
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.key == "owners-not-listed")
    );
    assert!(
        huge_bundle.record["judged"]["omittedUnapproved"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // Near BODY_LIMIT approved owners (380 x 39-char logins) + 400 x 39-char unapproved owners:
    // still fits MAX_BYTES, retains unapproved-owner-* observations, and replays to Failed.
    let approved_long: Vec<String> = (0..380usize)
        .map(|i| format!("approved-{i:04}-{}", "a".repeat(25)))
        .collect();
    assert!(approved_long.iter().all(|name| name.len() == 39));
    let approved_long_refs: Vec<&str> = approved_long.iter().map(String::as_str).collect();
    let approved_near_limit = settings(Some(&approved_long_refs));
    assert!(owners::APPROVED_OWNERS.accepts(&SettingValue::Names {
        names: approved_long.clone(),
    }));
    let mut near_limit_accounts: Vec<Account> = approved_long
        .iter()
        .enumerate()
        .map(|(i, login)| account((i + 1) as u64, login))
        .collect();
    for i in 0..400u64 {
        near_limit_accounts.push(account(
            10_000 + i,
            &format!("unapproved-{i:04}-{}", "u".repeat(23)),
        ));
    }
    let near_limit = judged(&Ok(near_limit_accounts), &approved_near_limit);
    let near_limit_bundle = assert_exports_and_replays(&near_limit, Outcome::Failed);
    assert!(
        near_limit
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with("unapproved-owner-")),
        "unapproved-owner-* observations must remain visible even near BODY_LIMIT"
    );
    assert!(
        near_limit_bundle.record["judged"]["omittedUnapproved"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
}

#[test]
fn large_unset_approved_owners_list_fits_portable_export_and_replays_insufficient_evidence() {
    // 1,600 39-char owners and 3,100 19-char owners while `approved_owners` is unset both overflow
    // MAX_BYTES if untrimmed; coupled trimming keeps owner-* observations, fits MAX_BYTES,
    // replays to InsufficientEvidence, and rejects forged approved settings.
    let long_owners: Vec<Account> = (1..=1_600u64)
        .map(|id| account(id, &format!("unset-owner-{id:05}-{}", "x".repeat(21))))
        .collect();
    let medium_owners: Vec<Account> = (1..=3_100u64)
        .map(|id| account(id, &format!("org-owner-user-{id:04}")))
        .collect();

    for accounts in [long_owners, medium_owners] {
        let total = accounts.len();
        let result = judged(&Ok(accounts), &settings(None));
        let bundle = assert_exports_and_replays(&result, Outcome::InsufficientEvidence);
        assert!(
            result
                .observations()
                .iter()
                .any(|fact| fact.key == "setting-missing")
        );
        assert!(
            result
                .observations()
                .iter()
                .any(|fact| fact.key == "owners-not-listed")
        );
        let listed_obs = result
            .observations()
            .iter()
            .filter(|fact| fact.key.starts_with("owner-"))
            .count();
        assert!(
            listed_obs > 0 && listed_obs < total,
            "expected partial owner-* observations for {total} owners, got {listed_obs}"
        );
        let kept_logins = bundle.record["judged"]["owners"].as_array().unwrap().len();
        let omitted_unset = bundle.record["judged"]["omittedUnset"].as_u64().unwrap() as usize;
        assert!(omitted_unset > 0);
        assert_eq!(kept_logins + omitted_unset, total);

        // Tampering recorded settings to approve every kept owner and claim Passed MUST fail
        // replay because `omittedUnset > 0` owners were not judged against an approved list.
        let kept_names = bundle.record["judged"]["owners"].clone();
        let forged_pass = edited(&result, |doc| {
            doc["settings"] = json!([{
                "key": owners::APPROVED_OWNERS.key,
                "label": owners::APPROVED_OWNERS.label,
                "state": "operator",
                "value": {"kind": "names", "names": kept_names}
            }]);
            doc["outcome"] = json!("passed");
        });
        assert!(
            forged_pass
                .replay_judged(
                    test_catalog::replayable_rules(),
                    &test_catalog::replay_judges(),
                )
                .is_err()
        );
    }
}

// ---------------------------------------------------------------------------------------
// Collection against synthetic GitHub
// ---------------------------------------------------------------------------------------

async fn read_owners_within(source: &Synthetic, limit: Duration) -> Result<Vec<Account>, Gap> {
    let (transport, credentials, server) = serve(source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let read = guarded(collect::organization_owners(
        &transport,
        &credentials,
        &installation,
        limit,
    ))
    .await;
    server.abort();
    read
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn synthetic_github_collects_paged_owners_and_classifies_permission_auth_and_paging_gaps() {
    let source = Synthetic::new(&ALL);
    source.with(|github| {
        github.owners = vec![(1, "Priya-Shah"), (2, "tomas-berg"), (3, "amara-okafor")];
    });
    let listed = read_owners_within(&source, UNLIMITED).await;
    assert_eq!(
        listed.as_ref().unwrap(),
        &vec![
            account(1, "Priya-Shah"),
            account(2, "tomas-berg"),
            account(3, "amara-okafor"),
        ]
    );
    source.with(|github| {
        assert!(
            github
                .requests
                .contains(&"/orgs/northwind/members?role=admin&page=1".to_owned())
        );
        assert!(
            github
                .requests
                .contains(&"/orgs/northwind/members?role=admin&page=2".to_owned())
        );
        let token = github.token_requests.last().unwrap();
        assert_eq!(token["permissions"], json!({"members": "read"}));
        assert!(token.get("repository_ids").is_none());
    });
    assert_eq!(
        decided(
            &listed,
            &settings(Some(&["priya-shah", "tomas-berg", "amara-okafor"]))
        ),
        Outcome::Passed
    );
    assert_eq!(
        decided(&listed, &settings(Some(&["priya-shah", "tomas-berg"]))),
        Outcome::Failed
    );

    // Incomplete paging (page 2 fails) is insufficient evidence even though page 1 was approved.
    source.with(|github| {
        github.refused.insert(
            "/orgs/northwind/members?role=admin&page=2".to_owned(),
            StatusCode::TOO_MANY_REQUESTS,
        );
    });
    let partial = read_owners_within(&source, UNLIMITED).await;
    let partial_result = judged(
        &partial,
        &settings(Some(&["priya-shah", "tomas-berg", "amara-okafor"])),
    );
    assert_eq!(partial_result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        partial_result.collection().coverage.reasons(),
        &[CoverageReason::RateLimit]
    );
    assert_eq!(replayed(&partial_result), Outcome::InsufficientEvidence);

    // HTTP 401 (expired/revoked credential) classifies as SourceUnavailable, NOT MissingPermission.
    source.with(|github| {
        github.refused.clear();
        github.refused.insert(
            "/orgs/northwind/members?role=admin&page=1".to_owned(),
            StatusCode::UNAUTHORIZED,
        );
    });
    let auth_err = read_owners_within(&source, UNLIMITED).await;
    assert_eq!(auth_err, Err(Gap::authentication()));
    let auth_result = judged(&auth_err, &settings(Some(&["priya-shah"])));
    assert_eq!(auth_result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        auth_result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !auth_result
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY))
    );

    // Stalled owners endpoint hits the time limit and yields SourceUnavailable.
    source.with(|github| {
        github.refused.clear();
        github.stalled = BTreeSet::from(["owners"]);
        github.stalled_hits.clear();
    });
    let timed_out = read_owners_within(&source, STALL_READ_LIMIT).await;
    assert!(
        source.with(|github| github.stalled_hits.contains("owners")),
        "owners endpoint was never reached before STALL_READ_LIMIT expired"
    );
    assert_eq!(
        timed_out,
        Err(Gap::because(CoverageReason::SourceUnavailable))
    );

    // Without Members (read) accepted, nothing is requested and the gap names `members`.
    let no_members = Synthetic::new(&["metadata", ORGANIZATION_ADMINISTRATION]);
    let missing = read_owners_within(&no_members, UNLIMITED).await;
    assert_eq!(missing, Err(Gap::missing(MEMBERS)));
    let missing_result = judged(&missing, &settings(Some(&["priya-shah"])));
    assert_eq!(missing_result.outcome(), Outcome::InsufficientEvidence);
    assert!(missing_result.observations().iter().any(|fact| {
        fact.key == format!("{}{MEMBERS}", run::MISSING_PERMISSION_KEY) && fact.detail == MEMBERS
    }));
    no_members.with(|github| {
        assert!(!github.requests.iter().any(|path| path.contains("/members")));
        assert!(github.token_requests.is_empty());
    });
}

// ---------------------------------------------------------------------------------------
// End-to-end through the real router and PostgreSQL
// ---------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_judges_org_owners_with_settings_and_live_setting_changes_do_not_change_replay() {
    use super::alerts::{latest_check, replay_export};

    let rule = rules::ORGANIZATION_OWNERS.id;
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.owners = vec![(1, "Priya-Shah"), (2, "tomas-berg")];
    });
    let test = &harness(&source).await;
    let run = || async move {
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        outcome_by_rule(&report["organization"])[rule].clone()
    };
    let set = |change: Value| async move {
        let (status, body) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            &format!("/api/test-catalog/{rule}/settings/approved_owners"),
            Some(change),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };
    let names =
        |values: &[&str]| json!({"state": "operator", "value": {"kind": "names", "names": values}});

    // Unset: waits for the approved owners list.
    assert_eq!(run().await, "insufficient_evidence");
    let waiting = latest_check(test, rule).await;

    // Confirmed empty (`State::None`): every owner is unapproved -> failed.
    set(json!({"state": "none"})).await;
    assert_eq!(run().await, "failed");
    let failed_none = latest_check(test, rule).await;

    // Partial approval (with whitespace and uppercase): second owner still unapproved -> failed.
    set(names(&["  PRIYA-SHAH  "])).await;
    assert_eq!(run().await, "failed");
    let failed_partial = latest_check(test, rule).await;

    // All owners approved (case-insensitive): passed.
    set(names(&["priya-shah", "TOMAS-BERG"])).await;
    assert_eq!(run().await, "passed");
    let passed = latest_check(test, rule).await;

    // Empty owner listing from GitHub never passes even with an approved list set.
    source.with(|github| github.owners.clear());
    assert_eq!(run().await, "insufficient_evidence");
    let empty_owners = latest_check(test, rule).await;

    // Clearing the live setting after capture never alters offline replay of earlier records.
    set(json!({"state": "cleared"})).await;
    assert_eq!(
        replay_export(test, &waiting).await.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        replay_export(test, &failed_none).await.outcome,
        Outcome::Failed
    );
    assert_eq!(
        replay_export(test, &failed_partial).await.outcome,
        Outcome::Failed
    );
    assert_eq!(replay_export(test, &passed).await.outcome, Outcome::Passed);
    assert_eq!(
        replay_export(test, &empty_owners).await.outcome,
        Outcome::InsufficientEvidence
    );

    // Large trimmed records (4,000 unapproved owners and 1,600 39-char unset owners) both store
    // cleanly, export HTTP 200 through POST /api/checks/{id}/connector-record, and replay offline.
    let now = chrono::Utc::now();
    let mut huge_unapproved = vec![account(1, "priya-shah")];
    for id in 10..4010u64 {
        huge_unapproved.push(account(id, &format!("owner-account-{id:05}")));
    }
    let large_failed = owners::result(
        &test.workspace,
        org_target(),
        &Ok(huge_unapproved),
        &settings(Some(&["priya-shah"])),
        now,
        now,
    );
    assert!(
        large_failed
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with("unapproved-owner-"))
    );
    let huge_unset_accounts: Vec<Account> = (1..=1_600u64)
        .map(|id| account(id, &format!("unset-owner-{id:05}-{}", "x".repeat(21))))
        .collect();
    let large_unset = owners::result(
        &test.workspace,
        org_target(),
        &Ok(huge_unset_accounts),
        &settings(None),
        now,
        now,
    );
    let (large_failed_id, large_unset_id) = {
        let mut conn = test.pool.acquire().await.unwrap();
        let failed_id = store::record(&mut conn, &test.workspace, &large_failed)
            .await
            .unwrap();
        let unset_id = store::record(&mut conn, &test.workspace, &large_unset)
            .await
            .unwrap();
        (failed_id, unset_id)
    };
    assert_eq!(
        replay_export(test, &large_failed_id).await.outcome,
        Outcome::Failed
    );
    assert_eq!(
        replay_export(test, &large_unset_id).await.outcome,
        Outcome::InsufficientEvidence
    );
    test.server.abort();
}
