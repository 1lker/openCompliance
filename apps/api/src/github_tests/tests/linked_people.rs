//! Organization accounts linked to current people: pass, fail, insufficient evidence, offline
//! receipt replay, synthetic GitHub paging and error handling, and end-to-end `run_now` against
//! the recorded HR roster.

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use open_compliance_connectors::{
    connector_contract::{CheckResult, Provider, portable},
    hr_roster::{self, Person, Recorded, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
};
use sha2::{Digest, Sha256};

use super::*;
use crate::github_tests::{
    linked_people::{
        self, ACCOUNT_LINKS, APPROVED_SERVICE_ACCOUNTS, Invitation, JUDGE, LEAVER_GRACE_DAYS,
        OrganizationAccountsFacts, PARAMETERS,
    },
    rules::ACCOUNTS_LINKED_TO_PEOPLE,
};

const WORKSPACE: &str = "northwind";

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

fn finished() -> DateTime<Utc> {
    at("2026-12-07T12:00:00Z")
}

fn ago(days: i64) -> NaiveDate {
    (finished() - ChronoDuration::days(days)).date_naive()
}

fn org_target() -> Target {
    Target {
        id: "9001".to_owned(),
        name: "northwind".to_owned(),
    }
}

fn active_person(id: &str, email: &str) -> Person {
    Person {
        id: id.to_owned(),
        status: Status::Active,
        source_status: "ACTIVE".to_owned(),
        start_date: Some(ago(365)),
        end_date: None,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
    }
}

fn not_started_person(id: &str, email: &str) -> Person {
    Person {
        status: Status::NotStarted,
        source_status: "HIRED".to_owned(),
        start_date: Some(ago(-14)),
        ..active_person(id, email)
    }
}

fn leaver_person(id: &str, email: Option<&str>, end: Option<NaiveDate>) -> Person {
    Person {
        id: id.to_owned(),
        status: Status::Leaver,
        source_status: "TERMINATED".to_owned(),
        start_date: Some(ago(500)),
        end_date: end,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: None,
        title: None,
    }
}

fn other_status_person(id: &str, email: &str) -> Person {
    Person {
        status: Status::Other,
        source_status: "LEAVE_OF_ABSENCE".to_owned(),
        ..active_person(id, email)
    }
}

fn roster(complete: bool, people: Vec<Person>) -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: finished() - ChronoDuration::hours(2),
            complete,
            people,
        },
    }
}

fn build_settings(
    links: Option<&[&str]>,
    services: Option<&[&str]>,
    grace: Option<u16>,
) -> Settings {
    let mut settings = Settings::defaults(PARAMETERS.parameters);
    if let Some(links) = links {
        settings = settings.with(
            ACCOUNT_LINKS.key,
            ACCOUNT_LINKS.normalized(SettingValue::Names {
                names: links.iter().map(|entry| (*entry).to_owned()).collect(),
            }),
        );
    }
    if let Some(services) = services {
        settings = settings.with(
            APPROVED_SERVICE_ACCOUNTS.key,
            APPROVED_SERVICE_ACCOUNTS.normalized(SettingValue::Names {
                names: services.iter().map(|name| (*name).to_owned()).collect(),
            }),
        );
    }
    if let Some(days) = grace {
        settings = settings.with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days });
    }
    settings
}

fn org_accounts(
    members: Vec<Account>,
    outside_collaborators: Vec<Account>,
    invitations: Vec<Invitation>,
) -> OrganizationAccountsFacts {
    OrganizationAccountsFacts {
        members: Ok(members),
        outside_collaborators: Ok(outside_collaborators),
        invitations: Ok(invitations),
    }
}

fn judged(
    accounts: &OrganizationAccountsFacts,
    recorded: Option<&Recorded>,
    settings: &Settings,
) -> CheckResult {
    linked_people::result(
        WORKSPACE,
        org_target(),
        accounts,
        recorded,
        settings,
        finished() - ChronoDuration::minutes(1),
        finished(),
    )
}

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

fn decided(
    accounts: &OrganizationAccountsFacts,
    recorded: Option<&Recorded>,
    settings: &Settings,
) -> Outcome {
    let result = judged(accounts, recorded, settings);
    assert!(
        !result
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster),
        "GitHub settings rules must never emit UnconfirmedRoster"
    );
    assert_eq!(replayed(&result), result.outcome());
    result.outcome()
}

fn edited(result: &CheckResult, edit: impl FnOnce(&mut Value)) -> portable::Bundle {
    let mut bundle = portable::export(WORKSPACE, result).unwrap();
    edit(&mut bundle.record);
    bundle.record.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&bundle.record).unwrap());
    bundle.check_id = format!("{}-{digest:x}", ACCOUNTS_LINKED_TO_PEOPLE.check_prefix);
    bundle
}

fn set_recorded_setting(document: &mut Value, key: &str, state: Value) {
    let settings = document["settings"].as_array_mut().unwrap();
    let setting = settings
        .iter_mut()
        .find(|setting| setting["key"] == key)
        .unwrap();
    let mut replaced = json!({"key": key, "label": setting["label"].clone()});
    for (name, value) in state.as_object().unwrap() {
        replaced[name] = value.clone();
    }
    *setting = replaced;
}

#[test]
fn pass_when_every_member_collaborator_and_invitation_matches_current_person_or_approved_service_account()
 {
    let people = roster(
        true,
        vec![
            active_person("w-1", "Priya@Northwind.example"),
            active_person("w-2", "lena@northwind.example"),
            active_person("w-3", "amara@northwind.example"),
            not_started_person("w-4", "noor@northwind.example"),
            active_person("w-5", "sam@northwind.example"),
        ],
    );
    let accounts = org_accounts(
        vec![account(1, "Priya-Shah"), account(2, "ci-release-bot")],
        vec![
            account(11, "lena-fischer"),
            account(12, "vendor-sync-service"),
        ],
        vec![
            Invitation {
                id: 101,
                login: None,
                email: Some("AMARA@northwind.example".to_owned()),
            },
            Invitation {
                id: 102,
                login: Some("noor-haddad".to_owned()),
                email: None,
            },
            Invitation {
                id: 103,
                login: Some("sam-lee".to_owned()),
                email: Some("sam@northwind.example".to_owned()),
            },
        ],
    );
    let settings = build_settings(
        Some(&[
            "Priya-Shah:priya@northwind.example",
            "lena-fischer:lena@northwind.example",
            "noor-haddad:noor@northwind.example",
        ]),
        Some(&["CI-Release-Bot", "vendor-sync-service"]),
        None,
    );
    let result = judged(&accounts, Some(&people), &settings);
    assert_eq!(result.outcome(), Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(
        !result
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY))
    );
    assert_eq!(replayed(&result), Outcome::Passed);

    // When every login is linked to a current person, approved_service_accounts and
    // leaver_grace_days may remain unset and the test still passes.
    let linked_only = org_accounts(vec![account(1, "priya-shah")], Vec::new(), Vec::new());
    let minimal_settings =
        build_settings(Some(&["priya-shah:priya@northwind.example"]), None, None);
    assert_eq!(
        decided(&linked_only, Some(&people), &minimal_settings),
        Outcome::Passed
    );
}

#[test]
fn fail_when_leaver_retains_access_past_grace_naming_membership_type_and_leaving_date() {
    let left_on = ago(30);
    let left_iso = left_on.format("%Y-%m-%d").to_string();
    let people = roster(
        true,
        vec![
            active_person("w-1", "priya@northwind.example"),
            leaver_person("w-2", Some("tomas@northwind.example"), Some(left_on)),
            leaver_person("w-3", Some("lena@northwind.example"), Some(left_on)),
            leaver_person("w-4", Some("gone@northwind.example"), Some(left_on)),
            leaver_person("w-5", Some("old-invite@northwind.example"), Some(left_on)),
        ],
    );
    let settings = build_settings(
        Some(&[
            "priya-shah:priya@northwind.example",
            "tomas-berg:tomas@northwind.example",
            "lena-fischer:lena@northwind.example",
            "old-invite:old-invite@northwind.example",
        ]),
        Some(&[]),
        Some(14),
    );

    // Leaver across member, outside collaborator, email invitation and username invitation.
    let accounts = org_accounts(
        vec![account(1, "priya-shah"), account(2, "tomas-berg")],
        vec![account(11, "lena-fischer")],
        vec![
            Invitation {
                id: 101,
                login: None,
                email: Some("gone@northwind.example".to_owned()),
            },
            Invitation {
                id: 102,
                login: Some("old-invite".to_owned()),
                email: None,
            },
        ],
    );
    let result = judged(&accounts, Some(&people), &settings);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(replayed(&result), Outcome::Failed);

    for (expected_identity, membership) in [
        ("tomas-berg", "member"),
        ("lena-fischer", "outside_collaborator"),
        ("gone@northwind.example", "invitation"),
        ("old-invite", "invitation"),
    ] {
        assert!(
            result.observations().iter().any(|fact| {
                fact.key.starts_with("account-0-")
                    && fact.detail.contains(expected_identity)
                    && fact.detail.contains(membership)
                    && fact.detail.contains(&left_iso)
            }),
            "missing failing observation for {expected_identity} ({membership}, {left_iso}): {:?}",
            result.observations()
        );
    }

    // Grace-day boundaries and checked calendar arithmetic.
    let single_leaver = |end| {
        (
            org_accounts(vec![account(2, "tomas-berg")], Vec::new(), Vec::new()),
            roster(
                true,
                vec![leaver_person(
                    "w-2",
                    Some("tomas@northwind.example"),
                    Some(end),
                )],
            ),
        )
    };
    for (end, grace, expected) in [
        (ago(14), Some(14), Outcome::Passed),
        (ago(15), Some(14), Outcome::Failed),
        (ago(0), Some(0), Outcome::Passed),
        (ago(1), Some(0), Outcome::Failed),
        (ago(0), None, Outcome::Passed),
        (ago(1), Some(u16::MAX), Outcome::Passed),
    ] {
        let (acc, ros) = single_leaver(end);
        let cfg = build_settings(
            Some(&["tomas-berg:tomas@northwind.example"]),
            Some(&[]),
            grace,
        );
        assert_eq!(
            decided(&acc, Some(&ros), &cfg),
            expected,
            "end={end} grace={grace:?}"
        );
    }
}

#[test]
fn fail_when_member_outside_collaborator_or_invitation_is_unmatched() {
    let people = roster(true, vec![active_person("w-1", "priya@northwind.example")]);
    let confirmed_settings = build_settings(
        Some(&[
            "priya-shah:priya@northwind.example",
            "ghost-linked:missing@northwind.example",
        ]),
        Some(&[]),
        Some(14),
    );
    let accounts = org_accounts(
        vec![
            account(1, "priya-shah"),
            account(2, "unknown-member"),
            account(3, "ghost-linked"),
        ],
        vec![account(11, "unknown-collab")],
        vec![
            Invitation {
                id: 101,
                login: Some("unknown-invitee".to_owned()),
                email: None,
            },
            Invitation {
                id: 102,
                login: None,
                email: Some("stranger@external.example".to_owned()),
            },
        ],
    );
    let result = judged(&accounts, Some(&people), &confirmed_settings);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(replayed(&result), Outcome::Failed);

    for (expected_identity, membership) in [
        ("unknown-member", "member"),
        ("ghost-linked", "member"),
        ("unknown-collab", "outside_collaborator"),
        ("unknown-invitee", "invitation"),
        ("stranger@external.example", "invitation"),
    ] {
        assert!(
            result.observations().iter().any(|fact| {
                fact.key.starts_with("account-0-")
                    && fact.detail.contains(expected_identity)
                    && fact.detail.contains(membership)
            }),
            "missing unmatched observation for {expected_identity} ({membership}): {:?}",
            result.observations()
        );
    }

    // An email-only invitation not on the roster fails even while account_links and
    // approved_service_accounts are unset.
    let email_unmatched = org_accounts(
        vec![account(1, "priya-shah")],
        Vec::new(),
        vec![Invitation {
            id: 200,
            login: None,
            email: Some("stranger@external.example".to_owned()),
        }],
    );
    let unset = build_settings(None, None, None);
    assert_eq!(
        decided(&email_unmatched, Some(&people), &unset),
        Outcome::Failed
    );
}

#[test]
fn insufficient_evidence_for_missing_incomplete_or_empty_hr_roster_never_passes() {
    let accounts = org_accounts(vec![account(1, "priya-shah")], Vec::new(), Vec::new());
    let settings = build_settings(
        Some(&["priya-shah:priya@northwind.example"]),
        Some(&[]),
        Some(14),
    );
    let incomplete = roster(false, vec![active_person("w-1", "priya@northwind.example")]);
    let empty = roster(true, Vec::new());

    for recorded in [None, Some(&incomplete), Some(&empty)] {
        let result = judged(&accounts, recorded, &settings);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            result.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable]
        );
        assert!(
            result
                .observations()
                .iter()
                .any(|fact| fact.key == "evidence-gap-roster"),
            "{:?}",
            result.observations()
        );
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn insufficient_evidence_for_missing_members_permission_unreadable_listing_or_empty_members() {
    let people = roster(true, vec![active_person("w-1", "priya@northwind.example")]);
    let settings = build_settings(
        Some(&["priya-shah:priya@northwind.example"]),
        Some(&[]),
        Some(14),
    );

    // Missing Members (read) permission names `members` in missing-permission-members.
    let missing_perm = OrganizationAccountsFacts {
        members: Err(Gap::missing(MEMBERS)),
        outside_collaborators: Err(Gap::missing(MEMBERS)),
        invitations: Err(Gap::missing(MEMBERS)),
    };
    let result = judged(&missing_perm, Some(&people), &settings);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(result.observations().iter().any(|fact| {
        fact.key == format!("{}{MEMBERS}", run::MISSING_PERMISSION_KEY) && fact.detail == MEMBERS
    }));
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // Expired/revoked credentials (401) map to SourceUnavailable, NOT MissingPermission.
    let auth_failed = OrganizationAccountsFacts {
        members: Err(Gap::authentication()),
        outside_collaborators: Err(Gap::authentication()),
        invitations: Err(Gap::authentication()),
    };
    let result = judged(&auth_failed, Some(&people), &settings);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !result
            .observations()
            .iter()
            .any(|fact| fact.key.starts_with(run::MISSING_PERMISSION_KEY))
    );
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // Incomplete paging on invitations while members and collaborators succeeded.
    let partial = OrganizationAccountsFacts {
        members: Ok(vec![account(1, "priya-shah")]),
        outside_collaborators: Ok(Vec::new()),
        invitations: Err(Gap::because(CoverageReason::PaginationGap)),
    };
    let result = judged(&partial, Some(&people), &settings);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // Empty members listing never passes.
    let empty_members = org_accounts(Vec::new(), Vec::new(), Vec::new());
    let result = judged(&empty_members, Some(&people), &settings);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // Malformed member, collaborator or invitation records (id == 0, blank, whitespace or control
    // chars) return unreadable InsufficientEvidence and still replay cleanly offline.
    for malformed in [
        org_accounts(vec![account(0, "priya-shah")], Vec::new(), Vec::new()),
        org_accounts(vec![account(1, "   ")], Vec::new(), Vec::new()),
        org_accounts(vec![account(1, "bad login")], Vec::new(), Vec::new()),
        org_accounts(vec![account(1, "bad\nlogin")], Vec::new(), Vec::new()),
        org_accounts(
            vec![account(1, "priya-shah")],
            vec![account(0, "lena-fischer")],
            Vec::new(),
        ),
        org_accounts(
            vec![account(1, "priya-shah")],
            vec![account(11, "bad collab")],
            Vec::new(),
        ),
        org_accounts(
            vec![account(1, "priya-shah")],
            Vec::new(),
            vec![Invitation {
                id: 0,
                login: Some("alice".to_owned()),
                email: None,
            }],
        ),
        org_accounts(
            vec![account(1, "priya-shah")],
            Vec::new(),
            vec![Invitation {
                id: 50,
                login: None,
                email: None,
            }],
        ),
        org_accounts(
            vec![account(1, "priya-shah")],
            Vec::new(),
            vec![Invitation {
                id: 51,
                login: Some("bad invite".to_owned()),
                email: None,
            }],
        ),
    ] {
        let result = judged(&malformed, Some(&people), &settings);
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{malformed:?}"
        );
        assert_eq!(
            result.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "{malformed:?}"
        );
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn insufficient_evidence_for_unset_settings_ambiguous_identities_and_conflicts_while_failures_stand()
 {
    let people = roster(
        true,
        vec![
            active_person("w-1", "priya@northwind.example"),
            leaver_person("w-2", Some("tomas@northwind.example"), Some(ago(30))),
            leaver_person("w-3", Some("noend@northwind.example"), None),
            other_status_person("w-4", "leave@northwind.example"),
            leaver_person("w-5-old", Some("fen@northwind.example"), Some(ago(200))),
            active_person("w-5-new", "fen@northwind.example"),
        ],
    );

    // Unset account_links and approved_service_accounts wait for both settings.
    let unlinked = org_accounts(vec![account(1, "priya-shah")], Vec::new(), Vec::new());
    let waiting_both = judged(&unlinked, Some(&people), &build_settings(None, None, None));
    assert_eq!(waiting_both.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        waiting_both.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(waiting_both.observations().iter().any(|fact| {
        fact.key == "setting-missing"
            && fact.detail.contains(ACCOUNT_LINKS.label)
            && fact.detail.contains(APPROVED_SERVICE_ACCOUNTS.label)
    }));
    assert_eq!(replayed(&waiting_both), Outcome::InsufficientEvidence);

    // Unset leaver_grace_days with a leaver past end_date waits for Leaver grace days.
    let leaver_acc = org_accounts(vec![account(2, "tomas-berg")], Vec::new(), Vec::new());
    let waiting_grace = judged(
        &leaver_acc,
        Some(&people),
        &build_settings(
            Some(&["tomas-berg:tomas@northwind.example"]),
            Some(&[]),
            None,
        ),
    );
    assert_eq!(waiting_grace.outcome(), Outcome::InsufficientEvidence);
    assert!(waiting_grace.observations().iter().any(|fact| {
        fact.key == "setting-missing" && fact.detail.contains(LEAVER_GRACE_DAYS.label)
    }));
    assert_eq!(replayed(&waiting_grace), Outcome::InsufficientEvidence);

    // Ambiguous roster email, unmapped HR status, leaver with no end date, duplicate account_links,
    // login in both account_links and approved_service_accounts, and conflicting dual invitations.
    let cases = [
        (
            "leaver without end date",
            org_accounts(vec![account(3, "noend-dev")], Vec::new(), Vec::new()),
            build_settings(
                Some(&["noend-dev:noend@northwind.example"]),
                Some(&[]),
                Some(14),
            ),
        ),
        (
            "unmapped HR status",
            org_accounts(vec![account(4, "leave-dev")], Vec::new(), Vec::new()),
            build_settings(
                Some(&["leave-dev:leave@northwind.example"]),
                Some(&[]),
                Some(14),
            ),
        ),
        (
            "duplicate roster work email",
            org_accounts(vec![account(5, "fen-dev")], Vec::new(), Vec::new()),
            build_settings(
                Some(&["fen-dev:fen@northwind.example"]),
                Some(&[]),
                Some(14),
            ),
        ),
        (
            "duplicate login in account_links",
            org_accounts(vec![account(1, "priya-shah")], Vec::new(), Vec::new()),
            build_settings(
                Some(&[
                    "priya-shah:priya@northwind.example",
                    "priya-shah:tomas@northwind.example",
                ]),
                Some(&[]),
                Some(14),
            ),
        ),
        (
            "login in both account_links and approved_service_accounts",
            org_accounts(vec![account(1, "priya-shah")], Vec::new(), Vec::new()),
            build_settings(
                Some(&["priya-shah:priya@northwind.example"]),
                Some(&["priya-shah"]),
                Some(14),
            ),
        ),
        (
            "dual invitation with conflicting link",
            org_accounts(
                vec![account(1, "priya-shah")],
                Vec::new(),
                vec![Invitation {
                    id: 90,
                    login: Some("dual-user".to_owned()),
                    email: Some("priya@northwind.example".to_owned()),
                }],
            ),
            build_settings(
                Some(&[
                    "priya-shah:priya@northwind.example",
                    "dual-user:tomas@northwind.example",
                ]),
                Some(&[]),
                Some(14),
            ),
        ),
        (
            "dual invitation matching roster email while login is a service account",
            org_accounts(
                vec![account(1, "priya-shah")],
                Vec::new(),
                vec![Invitation {
                    id: 91,
                    login: Some("svc-bot".to_owned()),
                    email: Some("priya@northwind.example".to_owned()),
                }],
            ),
            build_settings(
                Some(&["priya-shah:priya@northwind.example"]),
                Some(&["svc-bot"]),
                Some(14),
            ),
        ),
    ];
    for (label, acc, cfg) in cases {
        assert_eq!(
            decided(&acc, Some(&people), &cfg),
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // A confirmed failure still stands alongside an undecided account or unset setting.
    let mixed = org_accounts(
        vec![account(2, "tomas-berg"), account(3, "noend-dev")],
        Vec::new(),
        Vec::new(),
    );
    let mixed_cfg = build_settings(
        Some(&[
            "tomas-berg:tomas@northwind.example",
            "noend-dev:noend@northwind.example",
        ]),
        None,
        Some(14),
    );
    assert_eq!(decided(&mixed, Some(&people), &mixed_cfg), Outcome::Failed);
}

#[test]
fn parameter_validation_enforces_canonical_links_and_github_logins_with_no_defaults() {
    for parameter in PARAMETERS.parameters {
        assert!(parameter.default.is_none(), "{}", parameter.key);
    }
    let names = |items: &[&str]| SettingValue::Names {
        names: items.iter().map(|item| (*item).to_owned()).collect(),
    };
    assert!(ACCOUNT_LINKS.accepts(&names(&[
        "priya-shah:priya@northwind.example",
        "a:a@b.co",
        "alice_corp:ana.silva+eng@sub.northwind.co.uk",
    ])));
    for bad_link in [
        "priya-shah",
        "priya-shah:",
        ":priya@northwind.example",
        "priya-shah :priya@northwind.example",
        "priya-shah: priya@northwind.example",
        "priya-shah:a:b@northwind.example",
        "-bad:priya@northwind.example",
        "bad-:priya@northwind.example",
        "___:priya@northwind.example",
        "priya-shah:priya@localhost",
        "priya-shah:priya@@northwind.example",
        "priya-shah:priya@northwind..example",
        &format!("{}:a@b.co", "a".repeat(40)),
    ] {
        assert!(!ACCOUNT_LINKS.accepts(&names(&[bad_link])), "{bad_link}");
    }

    assert!(APPROVED_SERVICE_ACCOUNTS.accepts(&names(&[
        "a",
        "ci-bot",
        "alice_corp",
        &"a".repeat(39),
    ])));
    for bad_login in [
        "-bot",
        "bot-",
        "___",
        "bot name",
        "org/bot",
        "bot:email",
        &"a".repeat(40),
    ] {
        assert!(
            !APPROVED_SERVICE_ACCOUNTS.accepts(&names(&[bad_login])),
            "{bad_login}"
        );
    }

    // parse_invitation validation.
    assert_eq!(
        linked_people::parse_invitation(&json!({"id": 1, "login": "alice", "email": null})),
        Some(Invitation {
            id: 1,
            login: Some("alice".to_owned()),
            email: None,
        })
    );
    assert_eq!(
        linked_people::parse_invitation(
            &json!({"id": 2, "login": null, "email": "alice@northwind.example"})
        ),
        Some(Invitation {
            id: 2,
            login: None,
            email: Some("alice@northwind.example".to_owned()),
        })
    );
    for invalid in [
        json!({"login": "alice"}),
        json!({"id": 0, "login": "alice", "email": null}),
        json!({"id": 3, "login": null, "email": null}),
        json!({"id": 4, "login": "  ", "email": ""}),
        json!({"id": 5, "login": "bad login", "email": null}),
        json!({"id": 6, "login": null, "email": "bad email@northwind.example"}),
        json!({"id": 7, "login": 123, "email": null}),
    ] {
        assert!(
            linked_people::parse_invitation(&invalid).is_none(),
            "{invalid}"
        );
    }
}

#[test]
fn many_accounts_fit_within_portable_export_listing_failures_first() {
    let mut people_vec: Vec<Person> = (0..1500)
        .map(|n| active_person(&format!("w-{n}"), &format!("person-{n}@northwind.example")))
        .collect();
    people_vec.push(leaver_person(
        "w-leaver",
        Some("leaver@northwind.example"),
        Some(ago(40)),
    ));
    let mut invitations: Vec<Invitation> = (0..1500)
        .map(|n| Invitation {
            id: 1000 + n as u64,
            login: None,
            email: Some(format!("person-{n}@northwind.example")),
        })
        .collect();
    invitations.push(Invitation {
        id: 9999,
        login: None,
        email: Some("leaver@northwind.example".to_owned()),
    });
    let accounts = org_accounts(vec![account(1, "priya-shah")], Vec::new(), invitations);
    let people = roster(true, people_vec);
    let settings = build_settings(
        Some(&["priya-shah:person-0@northwind.example"]),
        Some(&[]),
        Some(14),
    );
    let result = judged(&accounts, Some(&people), &settings);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &result));
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.key == "account-0-invitation-9999"),
        "the failing leaver invitation must remain listed"
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.key == "accounts-not-listed")
    );
    assert_eq!(replayed(&result), Outcome::Failed);
}

#[test]
fn offline_replay_refuses_tampered_settings_and_impossible_inputs() {
    let people = roster(
        true,
        vec![
            active_person("w-1", "priya@northwind.example"),
            leaver_person("w-2", Some("tomas@northwind.example"), Some(ago(30))),
        ],
    );
    let leaver_accounts = org_accounts(
        vec![account(1, "priya-shah"), account(2, "tomas-berg")],
        Vec::new(),
        Vec::new(),
    );
    let failed = judged(
        &leaver_accounts,
        Some(&people),
        &build_settings(
            Some(&[
                "priya-shah:priya@northwind.example",
                "tomas-berg:tomas@northwind.example",
            ]),
            Some(&[]),
            Some(14),
        ),
    );
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(replayed(&failed), Outcome::Failed);

    // Changing grace days without changing outcome fails replay.
    for state in [
        json!({"state": "operator", "value": {"kind": "days", "days": 60}}),
        json!({"state": "unset"}),
    ] {
        let tampered = edited(&failed, |doc| {
            set_recorded_setting(doc, LEAVER_GRACE_DAYS.key, state);
        });
        assert!(
            tampered
                .replay_judged(
                    test_catalog::replayable_rules(),
                    &test_catalog::replay_judges()
                )
                .is_err()
        );
    }
    // Updating BOTH grace days to 60 and outcome to passed replays cleanly.
    let consistent_pass = edited(&failed, |doc| {
        set_recorded_setting(
            doc,
            LEAVER_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 60}}),
        );
        doc["outcome"] = json!("passed");
    });
    assert_eq!(
        consistent_pass
            .replay_judged(
                test_catalog::replayable_rules(),
                &test_catalog::replay_judges()
            )
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // Tampering approved_service_accounts or account_links fails replay.
    let service_accounts = org_accounts(
        vec![account(1, "priya-shah"), account(2, "ci-bot")],
        Vec::new(),
        Vec::new(),
    );
    let passed = judged(
        &service_accounts,
        Some(&people),
        &build_settings(
            Some(&["priya-shah:priya@northwind.example"]),
            Some(&["ci-bot"]),
            Some(14),
        ),
    );
    assert_eq!(passed.outcome(), Outcome::Passed);
    for (key, state) in [
        (APPROVED_SERVICE_ACCOUNTS.key, json!({"state": "none"})),
        (APPROVED_SERVICE_ACCOUNTS.key, json!({"state": "unset"})),
        (ACCOUNT_LINKS.key, json!({"state": "none"})),
        (ACCOUNT_LINKS.key, json!({"state": "unset"})),
        (
            ACCOUNT_LINKS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["Priya-Shah:Priya@Northwind.example"]}}),
        ),
        (
            ACCOUNT_LINKS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["priya-shah:other@northwind.example"]}}),
        ),
        (
            ACCOUNT_LINKS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["ci-bot:priya@northwind.example", "priya-shah:priya@northwind.example"]}}),
        ),
    ] {
        let tampered = edited(&passed, |doc| {
            set_recorded_setting(doc, key, state);
        });
        assert!(
            tampered
                .replay_judged(
                    test_catalog::replayable_rules(),
                    &test_catalog::replay_judges()
                )
                .is_err(),
            "tamper {key} should fail replay"
        );
    }

    // Direct JUDGE rejection of impossible/overflowing/malformed inputs and non-conforming settings.
    let valid_settings = build_settings(
        Some(&["priya-shah:priya@northwind.example"]),
        Some(&[]),
        Some(14),
    );
    let direct_judge = |settings: Settings, payload: Value| {
        (JUDGE.judge)(&portable::Judged {
            settings,
            judged: &payload,
            finished_at: finished(),
        })
    };
    for invalid in [
        // Incomplete sources with non-zero counts.
        json!({
            "sourcesComplete": false, "emailCurrent": 1, "emailUnmatched": 0,
            "emailLeavers": {}, "emailUndecided": 0, "linkedLogins": [],
            "dualInvitations": [], "unlinkedLogins": [], "conflictingLogins": []
        }),
        // Complete sources with zero accounts.
        json!({
            "sourcesComplete": true, "emailCurrent": 0, "emailUnmatched": 0,
            "emailLeavers": {}, "emailUndecided": 0, "linkedLogins": [],
            "dualInvitations": [], "unlinkedLogins": [], "conflictingLogins": []
        }),
        // Zero count inside linkedLogins.
        json!({
            "sourcesComplete": true, "emailCurrent": 0, "emailUnmatched": 0,
            "emailLeavers": {}, "emailUndecided": 0,
            "linkedLogins": [{"login": "priya-shah", "email": "priya@northwind.example", "roster": {"status": "current"}, "count": 0}],
            "dualInvitations": [], "unlinkedLogins": [], "conflictingLogins": []
        }),
        // Zero count inside emailLeavers.
        json!({
            "sourcesComplete": true, "emailCurrent": 0, "emailUnmatched": 0,
            "emailLeavers": {"2026-10-01": 0}, "emailUndecided": 0,
            "linkedLogins": [{"login": "priya-shah", "email": "priya@northwind.example", "roster": {"status": "current"}, "count": 1}],
            "dualInvitations": [], "unlinkedLogins": [], "conflictingLogins": []
        }),
        // Checked arithmetic overflow.
        json!({
            "sourcesComplete": true, "emailCurrent": usize::MAX, "emailUnmatched": 1,
            "emailLeavers": {}, "emailUndecided": 0,
            "linkedLogins": [{"login": "priya-shah", "email": "priya@northwind.example", "roster": {"status": "current"}, "count": 1}],
            "dualInvitations": [], "unlinkedLogins": [], "conflictingLogins": []
        }),
        // Overlapping linked and unlinked logins.
        json!({
            "sourcesComplete": true, "emailCurrent": 0, "emailUnmatched": 0,
            "emailLeavers": {}, "emailUndecided": 0,
            "linkedLogins": [{"login": "priya-shah", "email": "priya@northwind.example", "roster": {"status": "current"}, "count": 1}],
            "dualInvitations": [], "unlinkedLogins": ["priya-shah"], "conflictingLogins": []
        }),
        // Unsorted unlinkedLogins.
        json!({
            "sourcesComplete": true, "emailCurrent": 0, "emailUnmatched": 0,
            "emailLeavers": {}, "emailUndecided": 0,
            "linkedLogins": [], "dualInvitations": [],
            "unlinkedLogins": ["zed", "alpha"], "conflictingLogins": []
        }),
        // Unknown field.
        json!({
            "sourcesComplete": false, "emailCurrent": 0, "emailUnmatched": 0,
            "emailLeavers": {}, "emailUndecided": 0, "linkedLogins": [],
            "dualInvitations": [], "unlinkedLogins": [], "conflictingLogins": [],
            "extra": true
        }),
    ] {
        assert_eq!(
            direct_judge(valid_settings.clone(), invalid.clone()),
            None,
            "{invalid}"
        );
    }
    // Missing recorded settings are refused.
    assert_eq!(
        direct_judge(
            Settings::new(Vec::new()),
            json!({
                "sourcesComplete": false, "emailCurrent": 0, "emailUnmatched": 0,
                "emailLeavers": {}, "emailUndecided": 0, "linkedLogins": [],
                "dualInvitations": [], "unlinkedLogins": [], "conflictingLogins": []
            })
        ),
        None
    );
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn invitations_listing_pages_through_every_page_and_missing_members_permission_makes_no_call()
{
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.invitations = vec![
            json!({"id": 101, "login": "alice", "email": null}),
            json!({"id": 102, "login": null, "email": "bob@northwind.example"}),
            json!({"id": 103, "login": "carol", "email": "carol@northwind.example"}),
        ];
    });
    let (transport, credentials, server) = serve(&source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let listed =
        collect::organization_invitations(&transport, &credentials, &installation, UNLIMITED)
            .await
            .unwrap();
    assert_eq!(listed.len(), 3);
    assert!(source.with(|github| {
        github
            .requests
            .iter()
            .any(|path| path == "/orgs/northwind/invitations?page=2")
    }));

    // Incomplete paging (page 2 fails) returns Err(Gap), never partial success.
    source.with(|github| {
        github.refused.insert(
            "/orgs/northwind/invitations?page=2".to_owned(),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    });
    let incomplete =
        collect::organization_invitations(&transport, &credentials, &installation, UNLIMITED).await;
    assert!(incomplete.is_err(), "{incomplete:?}");

    // Expired/revoked token (401) returns SourceUnavailable, NOT MissingPermission.
    source.with(|github| {
        github.refused.clear();
        github.refused.insert(
            "/orgs/northwind/invitations?page=1".to_owned(),
            StatusCode::UNAUTHORIZED,
        );
    });
    let auth_err =
        collect::organization_invitations(&transport, &credentials, &installation, UNLIMITED)
            .await
            .unwrap_err();
    assert_eq!(auth_err.reason, CoverageReason::SourceUnavailable);
    assert_eq!(auth_err.permission, None);
    server.abort();

    // Without Members (read), no /orgs/ invitation call is attempted and Gap names `members`.
    let no_members = Synthetic::new(&["metadata"]);
    let (transport, credentials, server) = serve(&no_members).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let missing =
        collect::organization_invitations(&transport, &credentials, &installation, UNLIMITED)
            .await
            .unwrap_err();
    assert_eq!(missing, Gap::missing(MEMBERS));
    assert!(no_members.with(|github| {
        !github
            .requests
            .iter()
            .any(|path| path.starts_with("/orgs/"))
    }));
    server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_judges_org_accounts_against_hr_roster_and_replays_offline() {
    use super::alerts::{latest_check, replay_export};

    let rule = ACCOUNTS_LINKED_TO_PEOPLE.id;
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.members = vec![
            (1, "priya-shah", "enabled"),
            (2, "tomas-berg", "enabled"),
            (3, "ci-bot", "enabled"),
        ];
        github.outside_collaborators = vec![(11, "lena-fischer", "enabled")];
        github.invitations =
            vec![json!({"id": 101, "login": null, "email": "amara@northwind.example"})];
    });
    let test = &harness(&source).await;

    let run = || async move {
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        outcome_by_rule(&report["organization"])[rule].clone()
    };
    let set = |param: &'static str, change: Value| async move {
        let (status, body) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            &format!("/api/test-catalog/{rule}/settings/{param}"),
            Some(change),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };

    // Configure operator settings first.
    set(
        ACCOUNT_LINKS.key,
        json!({
            "state": "operator",
            "value": {
                "kind": "names",
                "names": [
                    "priya-shah:priya@northwind.example",
                    "tomas-berg:tomas@northwind.example",
                    "lena-fischer:lena@northwind.example"
                ]
            }
        }),
    )
    .await;
    set(
        APPROVED_SERVICE_ACCOUNTS.key,
        json!({"state": "operator", "value": {"kind": "names", "names": ["ci-bot"]}}),
    )
    .await;
    set(
        LEAVER_GRACE_DAYS.key,
        json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
    )
    .await;

    // 1. No HR roster recorded -> insufficient_evidence.
    assert_eq!(run().await, "insufficient_evidence");
    let no_roster = latest_check(test, rule).await;

    // 2. Incomplete HR roster recorded -> insufficient_evidence.
    let now = Utc::now();
    {
        let mut conn = test.pool.acquire().await.unwrap();
        hr_roster::record(
            &mut conn,
            &test.workspace,
            Provider::Rippling,
            &Roster {
                as_of: now - ChronoDuration::minutes(10),
                complete: false,
                people: Vec::new(),
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(run().await, "insufficient_evidence");

    // 3. Complete HR roster with all current people + approved service account -> passed.
    {
        let mut conn = test.pool.acquire().await.unwrap();
        hr_roster::record(
            &mut conn,
            &test.workspace,
            Provider::Rippling,
            &Roster {
                as_of: now - ChronoDuration::minutes(5),
                complete: true,
                people: vec![
                    active_person("w-1", "priya@northwind.example"),
                    active_person("w-2", "tomas@northwind.example"),
                    active_person("w-3", "lena@northwind.example"),
                    active_person("w-4", "amara@northwind.example"),
                ],
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(run().await, "passed");
    let passed = latest_check(test, rule).await;

    // 4. Tomas leaves past grace days -> failed.
    let left_date = (now - ChronoDuration::days(30)).date_naive();
    {
        let mut conn = test.pool.acquire().await.unwrap();
        hr_roster::record(
            &mut conn,
            &test.workspace,
            Provider::Rippling,
            &Roster {
                as_of: now,
                complete: true,
                people: vec![
                    active_person("w-1", "priya@northwind.example"),
                    leaver_person("w-2", Some("tomas@northwind.example"), Some(left_date)),
                    active_person("w-3", "lena@northwind.example"),
                    active_person("w-4", "amara@northwind.example"),
                ],
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(run().await, "failed");
    let failed = latest_check(test, rule).await;

    // 5. Clearing live settings leaves every recorded export replaying to its original verdict.
    set(ACCOUNT_LINKS.key, json!({"state": "cleared"})).await;
    set(APPROVED_SERVICE_ACCOUNTS.key, json!({"state": "cleared"})).await;
    set(LEAVER_GRACE_DAYS.key, json!({"state": "cleared"})).await;
    assert_eq!(
        replay_export(test, &no_roster).await.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(replay_export(test, &passed).await.outcome, Outcome::Passed);
    assert_eq!(replay_export(test, &failed).await.outcome, Outcome::Failed);

    test.server.abort();
}
