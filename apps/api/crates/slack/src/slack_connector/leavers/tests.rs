use chrono::{DateTime, Duration, NaiveDate, Utc};
use ring::digest::{SHA256, digest};
use serde_json::json;

use super::{
    LEAVER_GRACE_DAYS, LEAVERS_DEACTIVATED, LEAVERS_JUDGE, LEAVERS_PARAMETERS, leavers_result,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, Provider,
        portable::{self, Bundle, FORMAT},
    },
    hr_roster::{self, Person, Recorded, Roster, Status},
    slack_connector::{
        client::{AdminListing, AdminUser, Listing, Member, Profile, SlackError},
        rules::{
            ADMIN_USERS_READ, ENTERPRISE_SCOPES, Plan, REQUIRED_SCOPES, Reading, USERS_READ_EMAIL,
        },
    },
    test_settings::{Settings, State, Value},
};

const WORKSPACE: &str = "northwind";

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

/// When the run finished; every date below is counted from it.
fn finished() -> DateTime<Utc> {
    at("2026-12-06T10:00:05Z")
}

/// The day `days` before the run finished.
fn ago(days: i64) -> NaiveDate {
    (finished() - Duration::days(days)).date_naive()
}

fn scopes(list: &[&str]) -> Vec<String> {
    list.iter().map(|scope| (*scope).to_owned()).collect()
}

fn member(id: &str, name: &str, email: Option<&str>, deleted: bool) -> Member {
    Member {
        id: id.to_owned(),
        name: name.to_lowercase().replace(' ', "."),
        real_name: Some(name.to_owned()),
        deleted,
        is_bot: false,
        is_app_user: false,
        is_workflow_bot: false,
        is_stranger: false,
        is_admin: false,
        is_owner: false,
        is_primary_owner: false,
        has_2fa: Some(true),
        profile: Some(Profile {
            email: email.map(str::to_owned),
        }),
    }
}

fn admin_user(
    id: &str,
    email: Option<&str>,
    is_active: Option<bool>,
    deactivated_ts: Option<i64>,
) -> AdminUser {
    AdminUser {
        id: id.to_owned(),
        email: email.map(str::to_owned),
        is_active,
        is_bot: false,
        is_app_user: false,
        is_workflow_bot: false,
        is_stranger: false,
        deactivated_ts,
        has_2fa: Some(true),
        has_sso: Some(false),
    }
}

fn leaver(id: &str, email: Option<&str>, end: Option<NaiveDate>) -> Person {
    Person {
        id: id.to_owned(),
        status: Status::Leaver,
        source_status: "TERMINATED".to_owned(),
        start_date: Some(ago(900)),
        end_date: end,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

fn employee(id: &str, email: &str) -> Person {
    Person {
        status: Status::Active,
        source_status: "ACTIVE".to_owned(),
        end_date: None,
        ..leaver(id, Some(email), None)
    }
}

fn roster(people: Vec<Person>) -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: finished() - Duration::hours(2),
            complete: true,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

fn grace(days: Option<u16>) -> Settings {
    let settings = Settings::defaults(LEAVERS_PARAMETERS.parameters);
    match days {
        Some(days) => settings.with(LEAVER_GRACE_DAYS.key, Value::Days { days }),
        None => settings,
    }
}

fn reading<'a>(
    listing: &'a Listing,
    admin: Option<&'a AdminListing>,
    plan: Option<Plan>,
    granted: &'a [String],
) -> Reading<'a> {
    Reading {
        team_id: "T0NORTHWIND",
        team_name: "Northwind",
        plan,
        listing,
        admin,
        deactivated_admin: None,
        admins_and_owners: None,
        granted_scopes: granted,
        sso_enforces_mfa: false,
        started_at: at("2026-12-06T10:00:00Z"),
        finished_at: finished(),
    }
}

fn check(members: Vec<Member>, people: Vec<Person>, days: Option<u16>) -> CheckResult {
    let listing = Listing {
        members,
        error: None,
    };
    let granted = scopes(REQUIRED_SCOPES);
    let read = reading(&listing, None, Some(Plan::NotEnterprise), &granted);
    leavers_result(&read, WORKSPACE, Some(&roster(people)), &grace(days))
}

fn fact<'a>(result: &'a CheckResult, key: &str) -> Option<(&'a str, &'a str)> {
    result
        .observations()
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| (fact.label.as_str(), fact.detail.as_str()))
}

fn person<'a>(result: &'a CheckResult, id: &str) -> Option<(&'a str, &'a str)> {
    (0..4).find_map(|rank| fact(result, &format!("who-left-{rank}-{id}")))
}

fn replayed(result: &CheckResult) -> Outcome {
    let bundle = portable::export(WORKSPACE, result).unwrap();
    bundle
        .replay_judged([LEAVERS_DEACTIVATED], &[LEAVERS_JUDGE])
        .unwrap()
        .outcome
}

fn exported(mut document: serde_json::Value) -> Bundle {
    document.sort_all_objects();
    let hash = digest(&SHA256, &serde_json::to_vec(&document).unwrap());
    let hex: String = hash
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Bundle {
        format: FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: format!("{}-{hex}", LEAVERS_DEACTIVATED.check_prefix),
        record: document,
    }
}

fn edited(result: &CheckResult, edit: impl FnOnce(&mut serde_json::Value)) -> Bundle {
    let mut document = portable::export(WORKSPACE, result).unwrap().record;
    edit(&mut document);
    exported(document)
}

fn set_recorded(document: &mut serde_json::Value, key: &str, state: serde_json::Value) {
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
fn a_leaver_deactivated_or_with_no_account_passes_and_one_still_active_past_grace_fails() {
    let members = vec![
        member("U0CLEO", "Cleo Patel", Some("cleo@northwind.example"), true),
        member("U0ANA", "Ana Silva", Some("ana@northwind.example"), false),
    ];
    let people = vec![
        leaver("w-cleo", Some("cleo@northwind.example"), Some(ago(30))),
        leaver("w-gone", Some("gone@northwind.example"), Some(ago(30))),
        employee("w-ana", "ana@northwind.example"),
    ];
    let passed = check(members.clone(), people.clone(), Some(14));
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(
        passed.collection().coverage.state(),
        CoverageState::Complete
    );
    let (cleo_label, cleo_detail) = person(&passed, "w-cleo").unwrap();
    assert_eq!(cleo_label, "Account deactivated");
    assert!(
        cleo_detail.contains("U0CLEO") && cleo_detail.contains("deleted: true"),
        "{cleo_detail}"
    );
    assert_eq!(person(&passed, "w-gone").unwrap().0, "No account");
    assert!(
        person(&passed, "w-ana").is_none(),
        "a person still employed is not judged"
    );
    assert_eq!(replayed(&passed), Outcome::Passed);

    // Ana leaves and her Slack account is still active 30 days later, past the 14 grace days.
    let mut people = people;
    people[2] = leaver("w-ana", Some("ana@northwind.example"), Some(ago(30)));
    let failed = check(members, people, Some(14));
    assert_eq!(failed.outcome(), Outcome::Failed);
    let (label, detail) = person(&failed, "w-ana").unwrap();
    assert_eq!(label, "Account still active");
    assert!(
        detail.contains("ana@northwind.example")
            && detail.contains("U0ANA")
            && detail.contains("deleted: false"),
        "{detail}"
    );
    let summary = fact(&failed, "summary").unwrap().1;
    assert!(summary.starts_with("3 of 3 people who left"), "{summary}");
    assert_eq!(replayed(&failed), Outcome::Failed);
}

#[test]
fn a_leaver_inside_the_grace_days_is_not_due_and_boundary_is_exact() {
    let members = vec![
        member("U0CLEO", "Cleo Patel", Some("cleo@northwind.example"), true),
        member("U0ANA", "Ana Silva", Some("ana@northwind.example"), false),
    ];
    let ana = |end| vec![leaver("w-ana", Some("ana@northwind.example"), Some(end))];
    for (end, days, outcome) in [
        // The end date plus 14 days is today: not due yet.
        (ago(14), 14, Outcome::NotApplicable),
        (ago(15), 14, Outcome::Failed),
        // With 0 grace days, the end date itself is not due, the day after it is.
        (ago(0), 0, Outcome::NotApplicable),
        (ago(1), 0, Outcome::Failed),
        // Checked arithmetic with the largest grace days a setting holds.
        (ago(1), u16::MAX, Outcome::NotApplicable),
    ] {
        let result = check(members.clone(), ana(end), Some(days));
        assert_eq!(result.outcome(), outcome, "ended {end}, {days} grace days");
        assert_eq!(replayed(&result), outcome);
    }

    // Inside grace days alongside a deactivated leaver passes overall and marks Ana not due yet.
    let mixed = check(
        members,
        vec![
            leaver("w-cleo", Some("cleo@northwind.example"), Some(ago(30))),
            leaver("w-ana", Some("ana@northwind.example"), Some(ago(5))),
        ],
        Some(14),
    );
    assert_eq!(mixed.outcome(), Outcome::Passed);
    assert_eq!(person(&mixed, "w-cleo").unwrap().0, "Account deactivated");
    assert_eq!(person(&mixed, "w-ana").unwrap().0, "Not due yet");
    assert_eq!(replayed(&mixed), Outcome::Passed);
}

#[test]
fn unset_grace_days_leave_only_an_active_account_after_end_date_undecided() {
    let members = vec![
        member("U0CLEO", "Cleo Patel", Some("cleo@northwind.example"), true),
        member("U0ANA", "Ana Silva", Some("ana@northwind.example"), false),
    ];
    let undecided = check(
        members.clone(),
        vec![
            leaver("w-cleo", Some("cleo@northwind.example"), Some(ago(30))),
            leaver("w-ana", Some("ana@northwind.example"), Some(ago(30))),
        ],
        None,
    );
    assert_eq!(undecided.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        undecided.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        undecided.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(undecided.blocking_settings(), &[LEAVER_GRACE_DAYS.key]);
    assert_eq!(
        fact(&undecided, "evidence-gap-grace-days").unwrap().0,
        "Evidence gap"
    );
    assert_eq!(undecided.settings()[0].state, State::Unset);
    assert_eq!(person(&undecided, "w-ana").unwrap().0, "Undecided");
    assert_eq!(replayed(&undecided), Outcome::InsufficientEvidence);

    // Every leaver is already deactivated: unset grace days cannot change the outcome.
    let passed = check(
        members.clone(),
        vec![leaver(
            "w-cleo",
            Some("cleo@northwind.example"),
            Some(ago(30)),
        )],
        None,
    );
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(
        passed.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(fact(&passed, "evidence-gap-grace-days").is_none());
    assert_eq!(replayed(&passed), Outcome::Passed);

    // End date is today: not due regardless of grace days.
    let not_due = check(
        members,
        vec![leaver("w-ana", Some("ana@northwind.example"), Some(ago(0)))],
        None,
    );
    assert_eq!(not_due.outcome(), Outcome::NotApplicable);
    assert_eq!(person(&not_due, "w-ana").unwrap().0, "Not due yet");
    assert_eq!(replayed(&not_due), Outcome::NotApplicable);
}

#[test]
fn email_matching_ignores_case_and_whitespace_and_ignores_bots_and_duplicate_pages() {
    let mut bot = member("U0BOT", "Bot", Some("ana@northwind.example"), false);
    bot.is_bot = true;
    let slackbot = member(
        "USLACKBOT",
        "Slackbot",
        Some("ana@northwind.example"),
        false,
    );
    // Same human user appearing twice across pages is deduplicated by Slack user ID.
    let ana = member("U0ANA", "Ana Silva", Some("Ana@Northwind.example"), false);
    let result = check(
        vec![ana.clone(), ana, bot, slackbot],
        vec![leaver(
            "w-ana",
            Some(" ANA@northwind.EXAMPLE "),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(person(&result, "w-ana").unwrap().0, "Account still active");
    assert_eq!(replayed(&result), Outcome::Failed);
}

#[test]
fn non_human_and_stranger_accounts_without_email_do_not_degrade_coverage_or_block_passing() {
    let priya = member(
        "U0PRIYA",
        "Priya Shah",
        Some("priya@northwind.example"),
        false,
    );
    let cleo = member("U0CLEO", "Cleo Patel", Some("cleo@northwind.example"), true);
    let cleo_leaver = leaver("w-cleo", Some("cleo@northwind.example"), Some(ago(30)));

    let mut bot = member("U0BOT", "Deploy Bot", None, false);
    bot.is_bot = true;
    let mut app_user = member("U0APP", "Jira App", None, false);
    app_user.is_app_user = true;
    let mut workflow_bot = member("U0WORKFLOW", "Intake Workflow", None, false);
    workflow_bot.is_workflow_bot = true;
    let mut stranger = member("U0STRANGER", "Partner User", None, false);
    stranger.is_stranger = true;
    let slackbot = member("USLACKBOT", "Slackbot", None, false);

    // Each non-person account kind individually without an email must neither degrade coverage
    // nor prevent a passing leaver check.
    for (kind, excluded) in [
        ("bot", bot.clone()),
        ("app_user", app_user.clone()),
        ("workflow_bot", workflow_bot.clone()),
        ("stranger", stranger.clone()),
        ("slackbot", slackbot.clone()),
    ] {
        let result = check(
            vec![priya.clone(), cleo.clone(), excluded],
            vec![cleo_leaver.clone()],
            Some(14),
        );
        assert_eq!(result.outcome(), Outcome::Passed, "{kind}");
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete,
            "{kind}"
        );
        assert!(result.collection().coverage.reasons().is_empty(), "{kind}");
        assert!(
            fact(&result, "evidence-gap-member-emails").is_none(),
            "{kind}"
        );
        assert_eq!(replayed(&result), Outcome::Passed, "{kind}");
    }

    // Active non-person accounts carrying a leaver's email do not shadow or ambiguously match.
    let mut same_email_kinds = vec![bot, app_user, workflow_bot, stranger, slackbot];
    for excluded in &mut same_email_kinds {
        excluded.profile = Some(Profile {
            email: Some("cleo@northwind.example".to_owned()),
        });
    }
    let mut members = vec![priya, cleo];
    members.extend(same_email_kinds);
    let result = check(members, vec![cleo_leaver], Some(14));
    assert_eq!(result.outcome(), Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(person(&result, "w-cleo").unwrap().0, "Account deactivated");
    assert_eq!(replayed(&result), Outcome::Passed);
}

#[test]
fn enterprise_merge_does_not_reinsert_non_person_ids_excluded_by_users_list() {
    let granted = scopes(ENTERPRISE_SCOPES);
    let mut bot = member("U0BOT", "Deploy Bot", None, false);
    bot.is_bot = true;
    let mut app_user = member("U0APP", "Jira App", None, false);
    app_user.is_app_user = true;
    let mut workflow_bot = member("U0WORKFLOW", "Intake Workflow", None, false);
    workflow_bot.is_workflow_bot = true;
    let mut stranger = member("U0STRANGER", "Partner User", None, false);
    stranger.is_stranger = true;

    let listing = Listing {
        members: vec![
            member(
                "U0PRIYA",
                "Priya Shah",
                Some("priya@northwind.example"),
                false,
            ),
            member("U0CLEO", "Cleo Patel", Some("cleo@northwind.example"), true),
            bot,
            app_user,
            workflow_bot,
            stranger,
            member("USLACKBOT", "Slackbot", None, false),
        ],
        error: None,
    };
    // admin.users.list returns the same excluded IDs with all non-person flags omitted and no
    // email, plus an admin-only workflow bot flagged directly on AdminUser.
    let mut admin_only_workflow = admin_user("U0ADMINWF", None, Some(true), None);
    admin_only_workflow.is_workflow_bot = true;
    let admin = AdminListing {
        users: vec![
            admin_user("U0PRIYA", Some("priya@northwind.example"), Some(true), None),
            admin_user("U0BOT", None, Some(true), None),
            admin_user("U0APP", None, None, None),
            admin_user("U0WORKFLOW", None, Some(true), None),
            admin_user("U0STRANGER", None, Some(true), None),
            admin_only_workflow,
        ],
        error: None,
    };
    let deactivated_admin = AdminListing {
        users: vec![admin_user(
            "U0CLEO",
            Some("cleo@northwind.example"),
            Some(false),
            Some(1_762_387_200),
        )],
        error: None,
    };
    let read = Reading {
        deactivated_admin: Some(&deactivated_admin),
        ..reading(&listing, Some(&admin), Some(Plan::Enterprise), &granted)
    };
    let cleo_roster = roster(vec![leaver(
        "w-cleo",
        Some("cleo@northwind.example"),
        Some(ago(30)),
    )]);
    let result = leavers_result(&read, WORKSPACE, Some(&cleo_roster), &grace(Some(14)));
    assert_eq!(result.outcome(), Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(result.collection().coverage.reasons().is_empty());
    assert!(fact(&result, "evidence-gap-member-emails").is_none());
    assert_eq!(replayed(&result), Outcome::Passed);
}

#[test]
fn a_person_who_cannot_be_matched_to_one_account_is_undecided_and_a_failure_still_stands() {
    let members = vec![
        member("U0ANA", "Ana Silva", Some("ana@northwind.example"), false),
        member("U0BEN", "Ben Cho", Some("ben@northwind.example"), false),
        member("U0FEN", "Fen Wu", Some("fen@northwind.example"), false),
        member("U0GIL1", "Gil One", Some("gil@northwind.example"), false),
        member("U0GIL2", "Gil Two", Some("GIL@northwind.example"), true),
    ];
    let people = vec![
        leaver("w-nomail", None, Some(ago(30))),
        leaver("w-ben", Some("ben@northwind.example"), None),
        leaver("w-fen-old", Some("fen@northwind.example"), Some(ago(400))),
        employee("w-fen", "fen@northwind.example"),
        leaver("w-gil", Some("gil@northwind.example"), Some(ago(30))),
    ];
    let undecided = check(members.clone(), people.clone(), Some(14));
    assert_eq!(undecided.outcome(), Outcome::InsufficientEvidence);
    for id in ["w-nomail", "w-ben", "w-fen-old", "w-gil"] {
        assert_eq!(person(&undecided, id).unwrap().0, "Undecided", "{id}");
    }
    assert_eq!(replayed(&undecided), Outcome::InsufficientEvidence);

    // One confirmed failure stands despite undecided people.
    let mut people = people;
    people.push(leaver(
        "w-ana",
        Some("ana@northwind.example"),
        Some(ago(30)),
    ));
    let failed = check(members, people, Some(14));
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(person(&failed, "w-ana").unwrap().0, "Account still active");
    assert_eq!(replayed(&failed), Outcome::Failed);
}

#[test]
fn no_roster_or_incomplete_roster_is_insufficient_evidence_never_a_pass() {
    let listing = Listing {
        members: vec![member(
            "U0CLEO",
            "Cleo Patel",
            Some("cleo@northwind.example"),
            true,
        )],
        error: None,
    };
    let granted = scopes(REQUIRED_SCOPES);
    let read = reading(&listing, None, Some(Plan::NotEnterprise), &granted);
    let mut partial = roster(vec![leaver(
        "w-cleo",
        Some("cleo@northwind.example"),
        Some(ago(30)),
    )]);
    partial.roster.complete = false;
    for (recorded, said) in [
        (None, "No HR connector"),
        (Some(&partial), "not read in full"),
    ] {
        let result = leavers_result(&read, WORKSPACE, recorded, &grace(Some(14)));
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SourceUnavailable]
        );
        let (_, detail) = fact(&result, "evidence-gap-roster").unwrap();
        assert!(detail.contains(said), "{detail}");
        assert!(person(&result, "w-cleo").is_none());
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn missing_email_scope_or_unreadable_emails_is_insufficient_evidence_never_a_pass() {
    let people = vec![leaver(
        "w-gone",
        Some("gone@northwind.example"),
        Some(ago(30)),
    )];
    let people_roster = roster(people);

    // Scope header lacks users:read.email.
    let with_emails = Listing {
        members: vec![member(
            "U0PRIYA",
            "Priya Shah",
            Some("priya@northwind.example"),
            false,
        )],
        error: None,
    };
    let only_users_read = scopes(&["users:read"]);
    let read = reading(
        &with_emails,
        None,
        Some(Plan::NotEnterprise),
        &only_users_read,
    );
    let result = leavers_result(&read, WORKSPACE, Some(&people_roster), &grace(Some(14)));
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    let (_, detail) = fact(&result, "evidence-gap-email-scope").unwrap();
    assert!(detail.contains(USERS_READ_EMAIL), "{detail}");
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // Scopes not reported, and users.list returned no profile.email on any member.
    let no_emails = Listing {
        members: vec![member("U0PRIYA", "Priya Shah", None, false)],
        error: None,
    };
    let read = reading(&no_emails, None, Some(Plan::NotEnterprise), &[]);
    let result = leavers_result(&read, WORKSPACE, Some(&people_roster), &grace(Some(14)));
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert!(
        fact(&result, "evidence-gap-email-scope")
            .unwrap()
            .1
            .contains(USERS_READ_EMAIL)
    );
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // One active Slack member has no email while another does: cannot pass, but a confirmed active
    // leaver past grace days still fails.
    let partial_emails = vec![
        member(
            "U0PRIYA",
            "Priya Shah",
            Some("priya@northwind.example"),
            false,
        ),
        member("U0MYSTERY", "No Email", None, false),
        member("U0ANA", "Ana Silva", Some("ana@northwind.example"), false),
    ];
    let cannot_pass = check(
        partial_emails.clone(),
        vec![leaver(
            "w-gone",
            Some("gone@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(cannot_pass.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        cannot_pass.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        cannot_pass.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert!(fact(&cannot_pass, "evidence-gap-member-emails").is_some());
    assert_eq!(replayed(&cannot_pass), Outcome::InsufficientEvidence);

    let still_fails = check(
        partial_emails,
        vec![leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(still_fails.outcome(), Outcome::Failed);
    assert_eq!(replayed(&still_fails), Outcome::Failed);
}

#[test]
fn an_incomplete_or_empty_listing_is_insufficient_evidence_never_a_pass() {
    let people = roster(vec![leaver(
        "w-gone",
        Some("gone@northwind.example"),
        Some(ago(30)),
    )]);
    let granted = scopes(REQUIRED_SCOPES);
    for (listing, state, expected_reason) in [
        (
            Listing {
                members: vec![member(
                    "U0PRIYA",
                    "Priya Shah",
                    Some("priya@northwind.example"),
                    false,
                )],
                error: Some(SlackError::RateLimited),
            },
            CoverageState::Partial,
            CoverageReason::RateLimit,
        ),
        (
            Listing {
                members: Vec::new(),
                error: Some(SlackError::MissingScope),
            },
            CoverageState::Unknown,
            CoverageReason::MissingPermission,
        ),
        (
            Listing {
                members: Vec::new(),
                error: Some(SlackError::Authentication),
            },
            CoverageState::Unknown,
            CoverageReason::MissingPermission,
        ),
        (
            Listing {
                members: Vec::new(),
                error: Some(SlackError::NoActiveMembers),
            },
            CoverageState::Unknown,
            CoverageReason::SourceUnavailable,
        ),
        (
            Listing {
                members: Vec::new(),
                error: None,
            },
            CoverageState::Unknown,
            CoverageReason::SourceUnavailable,
        ),
    ] {
        let read = reading(&listing, None, Some(Plan::NotEnterprise), &granted);
        let result = leavers_result(&read, WORKSPACE, Some(&people), &grace(Some(14)));
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), state);
        assert_eq!(result.collection().coverage.reasons(), [expected_reason]);
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn enterprise_admin_users_list_uses_is_active_and_records_deactivated_ts() {
    let granted = scopes(ENTERPRISE_SCOPES);
    let listing = Listing {
        members: vec![
            member(
                "U0PRIYA",
                "Priya Shah",
                Some("priya@northwind.example"),
                false,
            ),
            member("U0CLEO", "Cleo Patel", Some("cleo@northwind.example"), true),
            // Removed from one workspace (`deleted: true`), still active in the Enterprise org.
            member("U0DEV", "Dev Rao", Some("dev@northwind.example"), true),
        ],
        error: None,
    };
    let admin = AdminListing {
        users: vec![
            admin_user("U0PRIYA", Some("priya@northwind.example"), Some(true), None),
            admin_user("U0DEV", Some("dev@northwind.example"), Some(true), None),
        ],
        error: None,
    };
    let deactivated_admin = AdminListing {
        users: vec![admin_user(
            "U0CLEO",
            Some("cleo@northwind.example"),
            Some(false),
            Some(1_762_387_200),
        )],
        error: None,
    };
    let read = Reading {
        deactivated_admin: Some(&deactivated_admin),
        ..reading(&listing, Some(&admin), Some(Plan::Enterprise), &granted)
    };

    // Cleo is deactivated on Enterprise with deactivated_ts recorded.
    let cleo_roster = roster(vec![leaver(
        "w-cleo",
        Some("cleo@northwind.example"),
        Some(ago(30)),
    )]);
    let passed = leavers_result(&read, WORKSPACE, Some(&cleo_roster), &grace(Some(14)));
    assert_eq!(passed.outcome(), Outcome::Passed);
    let (label, detail) = person(&passed, "w-cleo").unwrap();
    assert_eq!(label, "Account deactivated");
    assert!(
        detail.contains("U0CLEO")
            && detail.contains("is_active: false")
            && detail.contains("deactivated_ts 1762387200"),
        "{detail}"
    );
    assert_eq!(replayed(&passed), Outcome::Passed);

    // Dev is still active in admin.users.list (`is_active: true`) past grace days -> fails.
    let dev_roster = roster(vec![leaver(
        "w-dev",
        Some("dev@northwind.example"),
        Some(ago(30)),
    )]);
    let failed = leavers_result(&read, WORKSPACE, Some(&dev_roster), &grace(Some(14)));
    assert_eq!(failed.outcome(), Outcome::Failed);
    let (label, detail) = person(&failed, "w-dev").unwrap();
    assert_eq!(label, "Account still active");
    assert!(detail.contains("is_active: true"), "{detail}");
    assert_eq!(replayed(&failed), Outcome::Failed);

    // An active Enterprise user returned by admin.users.list without an explicit `is_active`
    // field still defaults to active and overrides `users.list` `deleted: true`.
    let omitted_flag_admin = AdminListing {
        users: vec![
            admin_user("U0PRIYA", Some("priya@northwind.example"), None, None),
            admin_user("U0DEV", Some("dev@northwind.example"), None, None),
        ],
        error: None,
    };
    let read_omitted_flag = Reading {
        deactivated_admin: Some(&deactivated_admin),
        ..reading(
            &listing,
            Some(&omitted_flag_admin),
            Some(Plan::Enterprise),
            &granted,
        )
    };
    let failed_omitted_flag = leavers_result(
        &read_omitted_flag,
        WORKSPACE,
        Some(&dev_roster),
        &grace(Some(14)),
    );
    assert_eq!(failed_omitted_flag.outcome(), Outcome::Failed);
    let (label, detail) = person(&failed_omitted_flag, "w-dev").unwrap();
    assert_eq!(label, "Account still active");
    assert!(detail.contains("is_active: true"), "{detail}");
    assert_eq!(replayed(&failed_omitted_flag), Outcome::Failed);

    // Refused admin.users.list (e.g., non-admin token or missing admin.users:read) never passes,
    // while a confirmed active leaver from users.list still fails; errors on both admin listings
    // are accumulated into coverage.
    let refused_admin = AdminListing {
        users: Vec::new(),
        error: Some(SlackError::MissingScope),
    };
    let throttled_deactivated = AdminListing {
        users: Vec::new(),
        error: Some(SlackError::RateLimited),
    };
    let read_refused = Reading {
        deactivated_admin: Some(&throttled_deactivated),
        ..reading(
            &listing,
            Some(&refused_admin),
            Some(Plan::Enterprise),
            &granted,
        )
    };
    let blocked = leavers_result(
        &read_refused,
        WORKSPACE,
        Some(&cleo_roster),
        &grace(Some(14)),
    );
    assert_eq!(blocked.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        blocked.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        blocked.collection().coverage.reasons(),
        [CoverageReason::MissingPermission, CoverageReason::RateLimit]
    );
    assert!(
        fact(&blocked, "evidence-gap-admin")
            .unwrap()
            .1
            .contains(ADMIN_USERS_READ)
    );
    assert_eq!(replayed(&blocked), Outcome::InsufficientEvidence);

    // A transient rate limit on deactivated_admin does not misreport missing admin.users:read.
    let read_throttled = Reading {
        deactivated_admin: Some(&throttled_deactivated),
        ..reading(&listing, Some(&admin), Some(Plan::Enterprise), &granted)
    };
    let throttled = leavers_result(
        &read_throttled,
        WORKSPACE,
        Some(&cleo_roster),
        &grace(Some(14)),
    );
    assert_eq!(throttled.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        throttled.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        throttled.collection().coverage.reasons(),
        [CoverageReason::RateLimit]
    );
    assert!(
        !fact(&throttled, "evidence-gap-admin")
            .unwrap()
            .1
            .contains(ADMIN_USERS_READ)
    );
    assert_eq!(replayed(&throttled), Outcome::InsufficientEvidence);

    let active_in_users_list = roster(vec![leaver(
        "w-priya",
        Some("priya@northwind.example"),
        Some(ago(30)),
    )]);
    let failed_despite_admin_gap = leavers_result(
        &read_refused,
        WORKSPACE,
        Some(&active_in_users_list),
        &grace(Some(14)),
    );
    assert_eq!(failed_despite_admin_gap.outcome(), Outcome::Failed);
    assert_eq!(
        failed_despite_admin_gap.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(replayed(&failed_despite_admin_gap), Outcome::Failed);
}

#[test]
fn enterprise_admin_errors_keep_partial_coverage_and_report_both_listings_in_either_order() {
    let granted = scopes(ENTERPRISE_SCOPES);
    let listing = Listing {
        members: vec![
            member(
                "U0PRIYA",
                "Priya Shah",
                Some("priya@northwind.example"),
                false,
            ),
            member("U0CLEO", "Cleo Patel", Some("cleo@northwind.example"), true),
        ],
        error: None,
    };
    let ok_admin = AdminListing {
        users: vec![admin_user(
            "U0PRIYA",
            Some("priya@northwind.example"),
            Some(true),
            None,
        )],
        error: None,
    };
    let missing_scope = AdminListing {
        users: Vec::new(),
        error: Some(SlackError::MissingScope),
    };
    let rate_limited = AdminListing {
        users: Vec::new(),
        error: Some(SlackError::RateLimited),
    };
    let plan_error = AdminListing {
        users: Vec::new(),
        error: Some(SlackError::Plan),
    };

    // Active leaver past grace + page-1 admin error keeps CoverageState::Partial (never Unknown).
    let active_leaver = roster(vec![leaver(
        "w-priya",
        Some("priya@northwind.example"),
        Some(ago(30)),
    )]);
    for (label, admin_listing, deactivated_listing) in [
        ("deactivated page-1 rate limit", &ok_admin, &rate_limited),
        ("both admin page-1 refused", &missing_scope, &missing_scope),
    ] {
        let read = Reading {
            deactivated_admin: Some(deactivated_listing),
            ..reading(
                &listing,
                Some(admin_listing),
                Some(Plan::Enterprise),
                &granted,
            )
        };
        let result = leavers_result(&read, WORKSPACE, Some(&active_leaver), &grace(Some(14)));
        assert_eq!(result.outcome(), Outcome::Failed, "{label}");
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Partial,
            "{label}"
        );
        assert_eq!(replayed(&result), Outcome::Failed, "{label}");
    }

    // Distinct errors on active and deactivated admin listings are both reported in either order,
    // so permission remediation is never hidden behind a transient rate limit.
    let cleo_roster = roster(vec![leaver(
        "w-cleo",
        Some("cleo@northwind.example"),
        Some(ago(30)),
    )]);
    for (order, active_listing, deactivated_listing) in [
        (
            "missing_scope then rate_limited",
            &missing_scope,
            &rate_limited,
        ),
        (
            "rate_limited then missing_scope",
            &rate_limited,
            &missing_scope,
        ),
    ] {
        let read = Reading {
            deactivated_admin: Some(deactivated_listing),
            ..reading(
                &listing,
                Some(active_listing),
                Some(Plan::Enterprise),
                &granted,
            )
        };
        let result = leavers_result(&read, WORKSPACE, Some(&cleo_roster), &grace(Some(14)));
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{order}");
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Partial,
            "{order}"
        );
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission, CoverageReason::RateLimit],
            "{order}"
        );
        let (_, detail) = fact(&result, "evidence-gap-admin").unwrap();
        assert!(detail.contains(ADMIN_USERS_READ), "{order}: {detail}");
        assert!(
            detail.contains(&SlackError::MissingScope.to_string()),
            "{order}: {detail}"
        );
        assert!(
            detail.contains(&SlackError::RateLimited.to_string()),
            "{order}: {detail}"
        );
        assert!(detail.contains("is_active=false"), "{order}: {detail}");
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence, "{order}");
    }

    // A plan error on admin.users.list records OutOfLicence and names the Enterprise plan.
    let read_plan = Reading {
        deactivated_admin: Some(&plan_error),
        ..reading(
            &listing,
            Some(&plan_error),
            Some(Plan::Enterprise),
            &granted,
        )
    };
    let plan_result = leavers_result(&read_plan, WORKSPACE, Some(&cleo_roster), &grace(Some(14)));
    assert_eq!(plan_result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        plan_result.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        plan_result.collection().coverage.reasons(),
        [CoverageReason::OutOfLicence]
    );
    let (_, plan_detail) = fact(&plan_result, "evidence-gap-admin").unwrap();
    assert!(
        plan_detail.contains(&SlackError::Plan.to_string())
            && plan_detail.contains("Enterprise plan")
            && !plan_detail.contains(ADMIN_USERS_READ),
        "{plan_detail}"
    );
    assert_eq!(replayed(&plan_result), Outcome::InsufficientEvidence);
}

#[test]
fn a_roster_with_nobody_who_left_is_not_applicable() {
    let result = check(
        vec![member(
            "U0ANA",
            "Ana Silva",
            Some("ana@northwind.example"),
            false,
        )],
        vec![employee("w-ana", "ana@northwind.example")],
        Some(14),
    );
    assert_eq!(result.outcome(), Outcome::NotApplicable);
    assert!(fact(&result, "summary-nobody-left").is_some());
    assert_eq!(replayed(&result), Outcome::NotApplicable);
}

#[test]
fn a_roster_with_many_leavers_records_a_result_that_still_exports() {
    let members: Vec<Member> = (0..1500)
        .map(|n| {
            member(
                &format!("U{n:05}"),
                &format!("Person {n}"),
                Some(&format!("person-{n}@northwind.example")),
                true,
            )
        })
        .chain([member(
            "UACTIVE",
            "Ana Silva",
            Some("ana@northwind.example"),
            false,
        )])
        .collect();
    let people: Vec<Person> = (0..1500)
        .map(|n| {
            leaver(
                &format!("w-{n}"),
                Some(&format!("person-{n}@northwind.example")),
                Some(ago(30)),
            )
        })
        .chain([leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )])
        .collect();
    let result = check(members, people, Some(14));
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &result));
    assert!(person(&result, "w-ana").is_some(), "the failure is listed");
    let (_, rest) = fact(&result, "unlisted-leavers").unwrap();
    assert!(rest.contains("more people who left"), "{rest}");
    assert!(
        fact(&result, "summary")
            .unwrap()
            .1
            .starts_with("1501 of 1501")
    );
    assert_eq!(replayed(&result), Outcome::Failed);
}

#[test]
fn the_summary_comes_before_the_people_and_failures_before_passes() {
    let members = vec![
        member(
            "U0AARON",
            "Aaron Cole",
            Some("aaron@northwind.example"),
            true,
        ),
        member("U0ZED", "Zed Park", Some("zed@northwind.example"), false),
    ];
    let result = check(
        members,
        vec![
            leaver("a-aaron", Some("aaron@northwind.example"), Some(ago(30))),
            leaver("z-zed", Some("zed@northwind.example"), Some(ago(30))),
        ],
        Some(14),
    );
    let keys: Vec<&str> = result
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    let at = |key: &str| keys.iter().position(|found| *found == key).unwrap();
    let of = |id: &str| {
        keys.iter()
            .position(|key| key.ends_with(&format!("-{id}")))
            .unwrap()
    };
    for key in ["plan", "roster", "setting-leaver_grace_days", "summary"] {
        assert!(
            at(key) < of("z-zed").min(of("a-aaron")),
            "{key} in {keys:?}"
        );
    }
    assert!(of("z-zed") < of("a-aaron"), "{keys:?}");
}

#[test]
fn replay_refuses_a_recorded_grace_period_that_contradicts_the_outcome() {
    let members = vec![
        member("U0CLEO", "Cleo Patel", Some("cleo@northwind.example"), true),
        member("U0ANA", "Ana Silva", Some("ana@northwind.example"), false),
    ];
    let people = vec![
        leaver("w-cleo", Some("cleo@northwind.example"), Some(ago(30))),
        leaver("w-ana", Some("ana@northwind.example"), Some(ago(30))),
    ];
    let failed = check(members.clone(), people.clone(), Some(14));
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(replayed(&failed), Outcome::Failed);

    let passed = check(members.clone(), people.clone(), Some(60));
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(replayed(&passed), Outcome::Passed);

    let unset = check(members, people, None);
    assert_eq!(unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&unset), Outcome::InsufficientEvidence);

    for (label, state) in [
        (
            "60 days with failed",
            json!({"state": "operator", "value": {"kind": "days", "days": 60}}),
        ),
        ("unset with failed", json!({"state": "unset"})),
    ] {
        let contradicted = edited(&failed, |document| {
            set_recorded(document, LEAVER_GRACE_DAYS.key, state);
        });
        assert!(
            contradicted
                .replay_judged([LEAVERS_DEACTIVATED], &[LEAVERS_JUDGE])
                .is_err(),
            "{label}"
        );
    }
    let consistent_pass = edited(&failed, |document| {
        set_recorded(
            document,
            LEAVER_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 60}}),
        );
        document["outcome"] = json!("passed");
    });
    assert_eq!(
        consistent_pass
            .replay_judged([LEAVERS_DEACTIVATED], &[LEAVERS_JUDGE])
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    let unset_to_14 = edited(&unset, |document| {
        set_recorded(
            document,
            LEAVER_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
        );
    });
    assert!(
        unset_to_14
            .replay_judged([LEAVERS_DEACTIVATED], &[LEAVERS_JUDGE])
            .is_err()
    );
}

#[test]
fn replay_refuses_recorded_settings_that_do_not_conform() {
    let passed = check(
        vec![member(
            "U0CLEO",
            "Cleo Patel",
            Some("cleo@northwind.example"),
            true,
        )],
        vec![leaver(
            "w-cleo",
            Some("cleo@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(passed.outcome(), Outcome::Passed);

    let cases: [(&str, Bundle); 7] = [
        (
            "missing leaver_grace_days",
            edited(&passed, |document| {
                document["settings"].as_array_mut().unwrap().clear();
            }),
        ),
        (
            "state none",
            edited(&passed, |document| {
                set_recorded(document, LEAVER_GRACE_DAYS.key, json!({"state": "none"}));
            }),
        ),
        (
            "wrong kind (names)",
            edited(&passed, |document| {
                set_recorded(
                    document,
                    LEAVER_GRACE_DAYS.key,
                    json!({"state": "operator", "value": {"kind": "names", "names": ["14"]}}),
                );
            }),
        ),
        (
            "wrong kind (range)",
            edited(&passed, |document| {
                set_recorded(
                    document,
                    LEAVER_GRACE_DAYS.key,
                    json!({"state": "operator", "value": {"kind": "range", "min": 1, "max": 14}}),
                );
            }),
        ),
        (
            "made-up default",
            edited(&passed, |document| {
                set_recorded(
                    document,
                    LEAVER_GRACE_DAYS.key,
                    json!({
                        "state": "default",
                        "value": {"kind": "days", "days": 14},
                        "source": "Example baseline",
                        "version": "1",
                    }),
                );
            }),
        ),
        (
            "wrong label",
            edited(&passed, |document| {
                document["settings"][0]["label"] = json!("Grace period");
            }),
        ),
        (
            "unexpected extra setting",
            edited(&passed, |document| {
                document["settings"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"key": "other", "label": "Other", "state": "unset"}));
            }),
        ),
    ];

    let accepted: Vec<&str> = cases
        .iter()
        .filter_map(|(name, bundle)| {
            bundle
                .replay_judged([LEAVERS_DEACTIVATED], &[LEAVERS_JUDGE])
                .is_ok()
                .then_some(*name)
        })
        .collect();
    assert!(
        accepted.is_empty(),
        "replay accepted non-conforming settings: {accepted:?}"
    );
}

#[test]
fn replay_refuses_inconsistent_judged_inputs() {
    let base = check(
        vec![member(
            "U0CLEO",
            "Cleo Patel",
            Some("cleo@northwind.example"),
            true,
        )],
        vec![leaver(
            "w-cleo",
            Some("cleo@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(replayed(&base), Outcome::Passed);

    let cases = [
        (
            "consistent stillActive",
            json!({"passed": 1, "undecided": 0, "stillActive": {"2026-11-06": 1}}),
            "failed",
            true,
        ),
        (
            "stillActive entry with count 0",
            json!({"passed": 0, "undecided": 0, "stillActive": {"2026-11-06": 0}}),
            "failed",
            false,
        ),
        (
            "passed plus stillActive overflows usize",
            json!({"passed": usize::MAX, "undecided": 0, "stillActive": {"2026-11-06": 1}}),
            "failed",
            false,
        ),
        (
            "passed plus undecided overflows usize",
            json!({"passed": usize::MAX, "undecided": 1, "stillActive": {}}),
            "insufficient_evidence",
            false,
        ),
        (
            "stillActive plus undecided overflows usize",
            json!({"passed": 0, "undecided": usize::MAX, "stillActive": {"2026-11-06": 1}}),
            "failed",
            false,
        ),
        (
            "two stillActive entries overflow usize",
            json!({
                "passed": 0,
                "undecided": 0,
                "stillActive": {"2026-11-05": usize::MAX, "2026-11-06": 1}
            }),
            "failed",
            false,
        ),
    ];

    let wrong: Vec<&str> = cases
        .into_iter()
        .filter_map(|(name, judged, outcome, replays)| {
            let forged = edited(&base, |document| {
                document["judged"] = judged;
                document["outcome"] = json!(outcome);
            });
            (forged
                .replay_judged([LEAVERS_DEACTIVATED], &[LEAVERS_JUDGE])
                .is_ok()
                != replays)
                .then_some(name)
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "unexpected replay outcome for judged inputs: {wrong:?}"
    );
}

#[test]
fn multi_hr_composed_roster_attributes_sources_overrides_active_and_reports_conflicts() {
    let members = vec![
        member(
            "U0BHR",
            "Bhr Leaver",
            Some("bhr-left@northwind.example"),
            true,
        ),
        member(
            "U0DEEL",
            "Deel Leaver",
            Some("deel-left@northwind.example"),
            true,
        ),
        member(
            "U0CONV",
            "Converted Person",
            Some("converted@northwind.example"),
            false,
        ),
        member(
            "U0CONF",
            "Conflict Person",
            Some("conflict@northwind.example"),
            false,
        ),
        member(
            "U0FAIL",
            "Still Active Leaver",
            Some("active-leaver@northwind.example"),
            false,
        ),
    ];
    let listing = Listing {
        members,
        error: None,
    };
    let granted = scopes(REQUIRED_SCOPES);
    let read = reading(&listing, None, Some(Plan::NotEnterprise), &granted);

    // 1. Two active HR sources (BambooHR + Deel): disjoint leavers + active-overrides-leaver
    //    combine into one roster with per-person source provenance -> Passed + offline replay.
    let composed_clean = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: finished() - Duration::hours(1),
                complete: true,
                people: vec![
                    leaver("b-1", Some("bhr-left@northwind.example"), Some(ago(30))),
                    employee("b-conv", "converted@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: finished() - Duration::hours(3),
                complete: true,
                people: vec![
                    leaver("d-1", Some("deel-left@northwind.example"), Some(ago(20))),
                    leaver("d-conv", Some("converted@northwind.example"), Some(ago(40))),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let passed = leavers_result(&read, WORKSPACE, &composed_clean, &grace(Some(14)));
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(replayed(&passed), Outcome::Passed);
    let roster_obs = passed
        .observations()
        .iter()
        .find(|obs| obs.key == "roster")
        .unwrap();
    assert!(
        roster_obs.detail.contains("BambooHR and Deel"),
        "{roster_obs:?}"
    );
    let bhr_obs = passed
        .observations()
        .iter()
        .find(|obs| obs.key.ends_with("-bamboohr:b-1"))
        .unwrap();
    assert!(bhr_obs.source.contains("BambooHR"), "{bhr_obs:?}");
    assert!(!bhr_obs.source.contains("Deel"), "{bhr_obs:?}");
    let deel_obs = passed
        .observations()
        .iter()
        .find(|obs| obs.key.ends_with("-deel:d-1"))
        .unwrap();
    assert!(deel_obs.source.contains("Deel"), "{deel_obs:?}");
    assert!(!deel_obs.source.contains("BambooHR"), "{deel_obs:?}");
    assert!(
        !passed
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("converted@northwind.example")),
        "active-overrides-leaver person must not be flagged as a leaver"
    );

    // 2. Incomplete second HR source fails closed naming the incomplete HR source.
    let incomplete_multi = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: finished() - Duration::hours(1),
                complete: true,
                people: vec![leaver(
                    "b-1",
                    Some("bhr-left@northwind.example"),
                    Some(ago(30)),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: finished() - Duration::hours(2),
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let incomplete = leavers_result(&read, WORKSPACE, &incomplete_multi, &grace(Some(14)));
    assert_eq!(incomplete.outcome(), Outcome::InsufficientEvidence);
    let (_, gap_detail) = fact(&incomplete, "evidence-gap-roster").unwrap();
    assert!(gap_detail.contains("BambooHR and Deel"), "{gap_detail}");
    assert!(gap_detail.contains("Deel"), "{gap_detail}");
    assert_eq!(replayed(&incomplete), Outcome::InsufficientEvidence);

    // 3. Conflicting person alongside clean leavers prevents false Pass -> InsufficientEvidence,
    //    emits hr-roster-conflict-0, and replays offline.
    let conflict_with_pass = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: finished() - Duration::hours(1),
                complete: true,
                people: vec![
                    leaver("b-1", Some("bhr-left@northwind.example"), Some(ago(30))),
                    employee("b-c", "conflict@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: finished() - Duration::hours(2),
                complete: true,
                people: vec![Person {
                    status: Status::NotStarted,
                    source_status: "PENDING".to_owned(),
                    end_date: None,
                    ..leaver("d-c", Some("conflict@northwind.example"), None)
                }],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let conflicted = leavers_result(&read, WORKSPACE, &conflict_with_pass, &grace(Some(14)));
    assert_eq!(conflicted.outcome(), Outcome::InsufficientEvidence);
    let (c_label, c_detail) = fact(&conflicted, "hr-roster-conflict-0").unwrap();
    assert_eq!(c_label, "Conflicting HR record");
    assert!(
        c_detail.contains("conflict@northwind.example"),
        "{c_detail}"
    );
    assert_eq!(replayed(&conflicted), Outcome::InsufficientEvidence);

    // 4. Conflicting person alongside an active leaver past grace preserves Failed and replays.
    let conflict_with_fail = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: finished() - Duration::hours(1),
                complete: true,
                people: vec![
                    leaver(
                        "b-fail",
                        Some("active-leaver@northwind.example"),
                        Some(ago(30)),
                    ),
                    employee("b-c", "conflict@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: finished() - Duration::hours(2),
                complete: true,
                people: vec![Person {
                    status: Status::NotStarted,
                    source_status: "PENDING".to_owned(),
                    end_date: None,
                    ..leaver("d-c", Some("conflict@northwind.example"), None)
                }],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let failed_with_conflict =
        leavers_result(&read, WORKSPACE, &conflict_with_fail, &grace(Some(14)));
    assert_eq!(failed_with_conflict.outcome(), Outcome::Failed);
    assert!(fact(&failed_with_conflict, "hr-roster-conflict-0").is_some());
    assert_eq!(replayed(&failed_with_conflict), Outcome::Failed);

    // 5. All-conflicting composed roster (`people.is_empty() && !conflicts.is_empty()`) reports
    //    HR conflicts with InsufficientEvidence rather than NotApplicable / empty roster.
    let all_conflicting = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: finished() - Duration::hours(1),
                complete: true,
                people: vec![employee("b-c", "conflict@northwind.example")],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: finished() - Duration::hours(2),
                complete: true,
                people: vec![Person {
                    status: Status::NotStarted,
                    source_status: "PENDING".to_owned(),
                    end_date: None,
                    ..leaver("d-c", Some("conflict@northwind.example"), None)
                }],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let all_conf_res = leavers_result(&read, WORKSPACE, &all_conflicting, &grace(Some(14)));
    assert_eq!(all_conf_res.outcome(), Outcome::InsufficientEvidence);
    assert!(fact(&all_conf_res, "summary-nobody-left").is_none());
    assert!(fact(&all_conf_res, "hr-roster-conflict-0").is_some());
    assert_eq!(replayed(&all_conf_res), Outcome::InsufficientEvidence);

    // 6. Legacy `Latest::Multiple` still fails closed cleanly.
    let legacy_multi = hr_roster::Latest::Multiple(vec![Provider::Bamboohr, Provider::Deel]);
    let legacy_res = leavers_result(&read, WORKSPACE, &legacy_multi, &grace(Some(14)));
    assert_eq!(legacy_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        fact(&legacy_res, "evidence-gap-roster")
            .unwrap()
            .1
            .contains("BambooHR and Deel")
    );
    assert_eq!(replayed(&legacy_res), Outcome::InsufficientEvidence);
}

#[test]
fn active_slack_account_shared_between_leaver_and_conflicting_hr_person_is_insufficient_not_failed()
{
    let granted = scopes(&[
        REQUIRED_SCOPES[0],
        REQUIRED_SCOPES[1],
        USERS_READ_EMAIL,
        ADMIN_USERS_READ,
    ]);
    let listing = Listing {
        members: vec![
            member(
                "U0PRIYA",
                "Priya Shah",
                Some("priya@northwind.example"),
                false,
            ),
            member(
                "U0SHARED",
                "Shared Account",
                Some("shared@northwind.example"),
                false,
            ),
        ],
        error: None,
    };
    let read = reading(&listing, None, Some(Plan::NotEnterprise), &granted);
    let shared_leaver = leaver("b-shared", Some("shared@northwind.example"), Some(ago(30)));
    let recorded = Recorded {
        provider: Provider::Bamboohr,
        roster: Roster {
            as_of: finished() - Duration::hours(1),
            complete: true,
            people: vec![shared_leaver.clone()],
            sources: Vec::new(),
            conflicts: vec![hr_roster::PersonConflict {
                work_email: "shared@northwind.example".to_owned(),
                kind: hr_roster::ConflictKind::ConflictingStatus,
                records: vec![
                    hr_roster::PersonSource::from_person(Provider::Bamboohr, &shared_leaver),
                    hr_roster::PersonSource {
                        provider: Provider::Deel,
                        person_id: "d-shared".to_owned(),
                        status: Status::NotStarted,
                        source_status: "PENDING".to_owned(),
                        start_date: None,
                        end_date: None,
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: None,
                        screening: None,
                    },
                ],
            }],
        },
    };
    let res = leavers_result(&read, WORKSPACE, Some(&recorded), &grace(Some(14)));
    assert_eq!(
        res.outcome(),
        Outcome::InsufficientEvidence,
        "active account shared with a conflicting HR person must be Ambiguous, never Failed"
    );
    let (label, _) = person(&res, "b-shared").unwrap();
    assert_eq!(label, "Undecided");
    assert!(fact(&res, "hr-roster-conflict-0").is_some());
    assert_eq!(replayed(&res), Outcome::InsufficientEvidence);
}
