use super::*;

/// The source of `schedulers.rs`, without comments, with every run of whitespace removed.
fn compact_source() -> String {
    include_str!("../schedulers.rs")
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<String>()
        .split_whitespace()
        .collect()
}

/// The end of the call whose opening parenthesis is at `open`.
fn closing_paren(source: &str, open: usize) -> usize {
    let mut depth = 0;
    for (offset, character) in source[open..].char_indices() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return open + offset;
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced call at {open}");
}

#[test]
fn every_connector_setting_mistake_turns_only_that_connector_off() {
    let source = compact_source();
    let mut loads = 0;
    for (start, _) in source.match_indices("Config::load(") {
        loads += 1;
        let open = start + "Config::load".len();
        let close = closing_paren(&source, open);
        let after = &source[close + 1..];
        let statement_start = source[..start].rfind([';', '{']).map_or(0, |at| at + 1);
        let statement = &source[statement_start..start];
        let call = &source[statement_start..=close];
        // `?`, `unwrap` or `expect` on a load would stop the server on one bad connector setting.
        assert!(
            !after.starts_with('?')
                && !after.starts_with(".unwrap")
                && !after.starts_with(".expect"),
            "a connector's settings must never stop the server: {call}"
        );
        if statement.contains("enabled_or_off(") {
            continue;
        }
        // A load kept aside to remember that it was refused goes through enabled_or_off next.
        let binding = statement
            .strip_prefix("let")
            .and_then(|rest| rest.split_once('='))
            .map(|(name, _)| name.to_owned())
            .unwrap_or_else(|| panic!("a connector load outside enabled_or_off: {call}"));
        assert!(
            source[close..].contains(&format!("let{binding}=enabled_or_off(")),
            "{binding} must go through enabled_or_off: {call}"
        );
    }
    // Every connector the server starts with its own settings.
    assert!(loads >= 34, "found {loads} connector loads");
}

#[test]
fn each_refused_source_control_connector_counts_for_the_workspace_its_own_settings_name() {
    let setting = |key: &str| match key {
        "OPEN_COMPLIANCE_GITHUB_WORKSPACE" => Some("from-github".to_owned()),
        "OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE" => Some(" from-azure-devops ".to_owned()),
        "OPEN_COMPLIANCE_BITBUCKET_WORKSPACE" => Some("from-bitbucket".to_owned()),
        "OPEN_COMPLIANCE_GITLAB_WORKSPACE" => Some("from-gitlab".to_owned()),
        other => panic!("unexpected setting {other}"),
    };
    assert!(refused_source_control(RefusedSourceControl::default(), setting).is_empty());
    for (refused, expected) in [
        (
            RefusedSourceControl {
                github: true,
                ..Default::default()
            },
            (Provider::Github, "from-github"),
        ),
        (
            RefusedSourceControl {
                azure_devops: true,
                ..Default::default()
            },
            (Provider::AzureDevops, "from-azure-devops"),
        ),
        (
            RefusedSourceControl {
                bitbucket: true,
                ..Default::default()
            },
            (Provider::Bitbucket, "from-bitbucket"),
        ),
        (
            RefusedSourceControl {
                gitlab: true,
                ..Default::default()
            },
            (Provider::Gitlab, "from-gitlab"),
        ),
    ] {
        assert_eq!(
            refused_source_control(refused, setting),
            vec![(expected.0, Some(expected.1.to_owned()))]
        );
    }
    let all = RefusedSourceControl {
        github: true,
        azure_devops: true,
        bitbucket: true,
        gitlab: true,
    };
    assert_eq!(refused_source_control(all, setting).len(), 4);
}

#[test]
fn a_refused_connector_that_names_no_valid_workspace_counts_for_every_workspace() {
    let refused = RefusedSourceControl {
        gitlab: true,
        ..Default::default()
    };
    for value in [
        None,
        Some(String::new()),
        Some("not a workspace!".to_owned()),
        Some("demo".to_owned()),
    ] {
        let scope = ScmDeploymentScope {
            refused: refused_source_control(refused, |_| value.clone()),
            ..Default::default()
        };
        assert_eq!(scope.refused, vec![(Provider::Gitlab, None)], "{value:?}");
        for workspace in ["northwind", "acme"] {
            assert_eq!(
                scope.for_workspace(workspace).refused,
                vec![Provider::Gitlab]
            );
        }
    }
    let named = ScmDeploymentScope {
        refused: refused_source_control(refused, |_| Some("northwind".to_owned())),
        ..Default::default()
    };
    assert_eq!(
        named.for_workspace("northwind").refused,
        vec![Provider::Gitlab]
    );
    assert!(named.for_workspace("acme").refused.is_empty());
}
