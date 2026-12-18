use super::*;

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
