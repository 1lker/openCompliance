use std::collections::{BTreeSet, HashMap};

use super::*;

/// A lookup over `values`, as the environment would answer it.
fn settings(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let values: HashMap<String, String> = values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    move |key: &str| values.get(key).cloned()
}

fn ids(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(ToString::to_string).collect()
}

#[test]
fn the_user_test_settings_keep_their_defaults_when_unset_or_empty_and_read_lists_and_counts() {
    assert_eq!(
        load_parameters(&settings(&[])).unwrap(),
        Parameters::default()
    );
    // The compose file passes an unset setting as an empty value.
    let empty = USER_TEST_SETTINGS.map(|key| (key, ""));
    assert_eq!(
        load_parameters(&settings(&empty)).unwrap(),
        Parameters::default()
    );
    let parameters = load_parameters(&settings(&[
        (EXCLUDED_ACCOUNTS, " 1001 , svc-2"),
        (BREAK_GLASS_ACCOUNTS, "1003"),
        (MIN_SUPER_ADMINS, "1"),
        (MAX_SUPER_ADMINS, " 3 "),
    ]))
    .unwrap();
    assert_eq!(parameters.excluded_accounts(), &ids(&["1001", "svc-2"]));
    assert_eq!(parameters.break_glass_accounts(), &ids(&["1003"]));
    assert_eq!(
        (parameters.min_super_admins(), parameters.max_super_admins()),
        (1, 3)
    );
    // The leaver grace days have no default: unset stays unset, and zero is a value.
    assert_eq!(Parameters::default().leaver_grace_days(), None);
    for (value, days) in [(" 14 ", 14), ("0", 0)] {
        let parameters = load_parameters(&settings(&[(LEAVER_GRACE_DAYS, value)])).unwrap();
        assert_eq!(parameters.leaver_grace_days(), Some(days), "{value}");
    }
}

#[test]
fn a_malformed_user_test_setting_is_refused_and_named() {
    for (key, value) in [
        (EXCLUDED_ACCOUNTS, "1001,"),
        (EXCLUDED_ACCOUNTS, "user one"),
        (BREAK_GLASS_ACCOUNTS, "groups/1003"),
        (MIN_SUPER_ADMINS, "two"),
        (MAX_SUPER_ADMINS, "-1"),
        // Above the default maximum.
        (MIN_SUPER_ADMINS, "9"),
        (LEAVER_GRACE_DAYS, "two weeks"),
        (LEAVER_GRACE_DAYS, "-1"),
        (LEAVER_GRACE_DAYS, "1.5"),
    ] {
        let error = load_parameters(&settings(&[(key, value)])).unwrap_err();
        assert!(error.to_string().contains(key), "{key}={value}: {error}");
    }
}

#[test]
fn a_user_test_setting_without_the_connector_settings_stops_the_start() {
    let policy = access::AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    assert!(
        Config::from_settings(&policy, true, &settings(&[]))
            .unwrap()
            .is_none()
    );
    let empty = USER_TEST_SETTINGS.map(|key| (key, ""));
    assert!(
        Config::from_settings(&policy, true, &settings(&empty))
            .unwrap()
            .is_none()
    );
    for key in USER_TEST_SETTINGS {
        assert!(
            Config::from_settings(&policy, true, &settings(&[(key, "2")])).is_err(),
            "{key} alone was ignored"
        );
    }
    // With the connector set up, a malformed setting is named before any file is read.
    let connector = [
        ("OPEN_COMPLIANCE_GOOGLE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_GOOGLE_CUSTOMER", "C01abc"),
        ("OPEN_COMPLIANCE_GOOGLE_CLIENT_ID", "fixture"),
        (
            "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
            "/run/secrets/google_client_secret",
        ),
    ];
    let mut malformed = connector.to_vec();
    malformed.push((MAX_SUPER_ADMINS, "eight"));
    let error = Config::from_settings(&policy, true, &settings(&malformed))
        .err()
        .unwrap();
    assert!(error.to_string().contains(MAX_SUPER_ADMINS), "{error}");
}
