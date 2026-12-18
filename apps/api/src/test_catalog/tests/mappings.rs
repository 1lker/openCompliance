use super::*;

#[test]
fn a_catalog_that_disagrees_with_the_library_refuses_to_start_naming_the_rule_and_codes() {
    // A library entry names a rule version the catalog does not describe.
    let mut library = shipped_library().clone();
    naming_entry_mut(&mut library, github::RULE.version).automated_rule =
        Some("github.change-approval@9".into());
    let problems = validate(SHIPPED, &library).unwrap_err();
    let unknown = problems
        .iter()
        .find_map(|problem| match problem {
            CatalogProblem::UnknownRule { rule, codes, .. } => Some((rule, codes)),
            _ => None,
        })
        .unwrap();
    assert_eq!(unknown.0, "github.change-approval@9");
    assert!(
        unknown
            .1
            .contains(&"aicpa-soc2-security/2017 CC8.1".to_owned())
    );
    // The catalog rule it used to name is now named by no entry.
    assert!(problems.contains(&CatalogProblem::UnnamedRule(GITHUB)));

    // A catalog rule no library entry names.
    let mut library = shipped_library().clone();
    naming_entry_mut(&mut library, google::ADMIN_RULE.version).automated_rule = None;
    assert_eq!(
        validate(SHIPPED, &library),
        Err(vec![CatalogProblem::UnnamedRule(GOOGLE)])
    );

    let mut stale = SHIPPED.to_vec();
    stale[1].versions = &[];
    assert!(validate(&stale, shipped_library()).is_err());
    let duplicate = [SHIPPED[0], SHIPPED[0], SHIPPED[1]];
    assert!(validate(&duplicate, shipped_library()).is_err());
}
