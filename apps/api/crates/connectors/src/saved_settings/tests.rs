use open_compliance_core::server_secret::EncryptionSecret;

use super::*;

#[test]
fn a_secret_is_bound_to_its_provider_and_setting() {
    let secret = EncryptionSecret::from_bytes(&[7; 32]);
    let datadog = connection(Provider::Datadog).expect("Datadog connects from the app");
    let rows = validate(
        Scope::Installation,
        datadog,
        &[(
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE".into(),
            Change::Set("  key-1\n".into()),
        )],
        Some(&secret),
    )
    .expect("a key is accepted");
    let sealed = rows[0].1.clone().expect("a secret is sealed");
    let opens = |scope, provider, setting: &str, sealed: &[u8]| {
        secret.can_open(
            Purpose::ConnectorSetting,
            &aad(scope, provider, setting),
            sealed,
        )
    };
    let key = "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE";
    let other = "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE";
    let installation = Scope::Installation;
    assert!(opens(installation, Provider::Datadog, key, &sealed));
    assert!(!opens(installation, Provider::Datadog, other, &sealed));
    assert!(!opens(installation, Provider::Okta, key, &sealed));
    assert_eq!(rows[0].2, None, "a secret is never stored as text");
    // Values sealed before settings had a workspace still open.
    assert_eq!(
        aad(installation, Provider::Datadog, key),
        b"datadog\0OPEN_COMPLIANCE_DATADOG_API_KEY_FILE"
    );

    // A workspace's own secret opens for that workspace alone.
    let acme = Scope::Workspace("acme");
    let rows = validate(
        acme,
        datadog,
        &[(key.into(), Change::Set("key-2".into()))],
        Some(&secret),
    )
    .expect("a key is accepted");
    let own = rows[0].1.clone().expect("a secret is sealed");
    assert!(opens(acme, Provider::Datadog, key, &own));
    assert!(!opens(acme, Provider::Datadog, other, &own));
    assert!(!opens(acme, Provider::Okta, key, &own));
    assert!(!opens(
        Scope::Workspace("globex"),
        Provider::Datadog,
        key,
        &own
    ));
    assert!(!opens(installation, Provider::Datadog, key, &own));
    assert!(!opens(acme, Provider::Datadog, key, &sealed));
}

#[test]
fn a_save_refuses_what_the_form_does_not_hold() {
    let secret = EncryptionSecret::from_bytes(&[7; 32]);
    let datadog = connection(Provider::Datadog).expect("Datadog connects from the app");
    let refused = |key: &str, change: Change, secret: Option<&EncryptionSecret>| {
        validate(
            Scope::Installation,
            datadog,
            &[(key.to_owned(), change)],
            secret,
        )
        .expect_err("refused")
    };
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
            Change::Set("/etc/passwd".into()),
            Some(&secret)
        ),
        SaveError::UnknownSetting("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE".into())
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_OKTA_ORG_URL",
            Change::Set("https://example.okta.com".into()),
            Some(&secret)
        ),
        SaveError::UnknownSetting("OPEN_COMPLIANCE_OKTA_ORG_URL".into()),
        "a setting of another connector"
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_WORKSPACE",
            Change::Set("other".into()),
            Some(&secret)
        ),
        SaveError::UnknownSetting("OPEN_COMPLIANCE_DATADOG_WORKSPACE".into()),
        "the app fills in the workspace"
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_SITE",
            Change::Set("  ".into()),
            Some(&secret)
        ),
        SaveError::InvalidValue("OPEN_COMPLIANCE_DATADOG_SITE".into())
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_SITE",
            Change::Set("datadoghq.com\nX=1".into()),
            Some(&secret)
        ),
        SaveError::InvalidValue("OPEN_COMPLIANCE_DATADOG_SITE".into())
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            Change::Set("key".into()),
            None
        ),
        SaveError::NoEncryptionSecret
    );
    assert_eq!(
        refused(
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            Change::Set("k".repeat(MAX_SECRET_BYTES + 1)),
            Some(&secret)
        ),
        SaveError::InvalidValue("OPEN_COMPLIANCE_DATADOG_API_KEY_FILE".into())
    );

    // Without a secret it needs, a connector has lost its settings, also when every field of its
    // form is optional or the server's environment still sets the rest.
    let has = |provider, set: &[&str]| {
        let fields: Vec<Current> = connection(provider)
            .expect("connects from the app")
            .fields
            .iter()
            .map(|field| Current {
                field,
                source: if set.contains(&field.key) {
                    Source::Environment
                } else {
                    Source::Unset
                },
                value: None,
            })
            .collect();
        configured(&fields)
    };
    let client = "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_ID";
    let pat = "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE";
    assert!(has(Provider::AzureDevops, &[pat]) && !has(Provider::AzureDevops, &[client]));
    // The server's own identity connects Azure DevOps without any field of the form.
    for (value, connects) in [("true", true), ("1", true), ("false", false), ("0", false)] {
        let identity = |key: &str| key.ends_with("_MANAGED_IDENTITY").then(|| value.to_owned());
        assert_eq!(
            environment_credential(Provider::AzureDevops, &identity),
            connects
        );
        assert!(!environment_credential(Provider::Bamboohr, &identity));
    }
    let subdomain = "OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN";
    let api_key = "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE";
    assert!(has(Provider::Bamboohr, &[subdomain, api_key]));
    assert!(!has(Provider::Bamboohr, &[subdomain]) && !has(Provider::Bamboohr, &[api_key]));

    // Forgetting every value the app saved removes the connection, on any connector. AWS goes on when
    // the server's environment sets the account: its own identity reads it.
    let account = "OPEN_COMPLIANCE_AWS_ACCOUNT_ID";
    let aws = connection(Provider::Aws).expect("AWS connects from the app");
    let keys: Vec<&str> = aws
        .fields
        .iter()
        .map(|field| field.key)
        .filter(|key| *key != account)
        .collect();
    let saved_with = |account_from| -> Vec<Current> {
        aws.fields
            .iter()
            .map(|field| Current {
                field,
                source: if field.key == account {
                    account_from
                } else {
                    Source::App
                },
                value: None,
            })
            .collect()
    };
    let clears = |keys: &[&str]| -> Vec<(String, Change)> {
        keys.iter()
            .map(|key| ((*key).to_owned(), Change::Clear))
            .collect()
    };
    let fields = saved_with(Source::Environment);
    assert!(forgets_all_saved(&fields, &clears(&keys)));
    assert!(!forgets_all_saved(&fields, &clears(&keys[1..])));
    assert!(!forgets_all_saved(&fields, &[]));
    let mut edit = clears(&keys);
    edit[0].1 = Change::Set("new".into());
    assert!(!forgets_all_saved(&fields, &edit));
    assert!(configured_where(&fields, |field| field.source == Source::Environment));
    let fields = saved_with(Source::App);
    assert!(!configured_where(&fields, |field| field.source == Source::Environment));

    // A secret saved for one address is not sent to another: it is entered again.
    let url = "OPEN_COMPLIANCE_FLEET_URL";
    let token = "OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE";
    let fleet = connection(Provider::Fleet).expect("Fleet connects from the app");
    let saved: Vec<Current> = fleet
        .fields
        .iter()
        .map(|field| Current {
            field,
            source: Source::App,
            value: (field.key == url).then(|| "https://fleet.example.com".into()),
        })
        .collect();
    let set = |key: &str, value: &str| (key.to_owned(), Change::Set(value.into()));
    let elsewhere = set(url, "https://other.example.net");

    assert!(sends_kept_secret_elsewhere(
        &saved,
        &[set(url, "https://other.example.net")]
    ));
    assert!(sends_kept_secret_elsewhere(
        &saved,
        &[(url.into(), Change::Clear)]
    ));
    assert!(!sends_kept_secret_elsewhere(
        &saved,
        &[elsewhere, set(token, "new")]
    ));
    assert!(!sends_kept_secret_elsewhere(
        &saved,
        &[set(url, "https://fleet.example.com")]
    ));
    assert!(!sends_kept_secret_elsewhere(
        &saved,
        &[set("OPEN_COMPLIANCE_FLEET_TEAM_ID", "4")]
    ));
    // A site under the provider's own domain is another address too.
    let site = "OPEN_COMPLIANCE_CONFLUENCE_SITE";
    let confluence = connection(Provider::Confluence).expect("Confluence connects from the app");
    let saved: Vec<Current> = confluence
        .fields
        .iter()
        .map(|field| Current {
            field,
            source: Source::App,
            value: (field.key == site).then(|| "northwind".into()),
        })
        .collect();
    assert!(sends_kept_secret_elsewhere(
        &saved,
        &[set(site, "southwind")]
    ));
    // So is a GitHub whose server another authority vouches for; the certificate itself is public.
    let authority = "OPEN_COMPLIANCE_GITHUB_CA_FILE";
    let key = "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE";
    let github = connection(Provider::Github).expect("GitHub connects from the app");
    let saved: Vec<Current> = github
        .fields
        .iter()
        .map(|field| Current {
            field,
            source: Source::App,
            value: (field.key == "OPEN_COMPLIANCE_GITHUB_URL").then(|| "https://github.com".into()),
        })
        .collect();
    // An empty GitHub address stands for the same github.com.
    let emptied = ("OPEN_COMPLIANCE_GITHUB_URL".into(), Change::Clear);
    assert!(!sends_kept_secret_elsewhere(&saved, &[emptied]));
    let replaced = set(authority, "new authority");
    assert!(sends_kept_secret_elsewhere(&saved, &[replaced]));
    // A secret of the server's environment has no field to enter it in again.
    let first = [set(authority, "first authority")];
    assert!(!sends_environment_secret_elsewhere(&saved, &first));
    let environment: Vec<Current> = github
        .fields
        .iter()
        .map(|field| Current {
            field,
            source: if field.key == key {
                Source::Environment
            } else {
                Source::Unset
            },
            value: None,
        })
        .collect();
    assert!(sends_environment_secret_elsewhere(&environment, &first));
    assert!(sends_kept_secret_elsewhere(
        &saved,
        &[set(
            "OPEN_COMPLIANCE_GITHUB_URL",
            "https://github.example.net"
        )]
    ));
    assert!(!sends_kept_secret_elsewhere(
        &saved,
        &[set(authority, "new authority"), set(key, "new")]
    ));
    assert!(!sends_kept_secret_elsewhere(
        &saved,
        &[(authority.to_owned(), Change::Clear)]
    ));
    // Adding another one in a second save, after removing it, is the same move.
    let mut without = saved;
    for current in &mut without {
        if current.field.key == authority {
            current.source = Source::Unset;
        }
    }
    let added = set(authority, "new authority");
    assert!(sends_kept_secret_elsewhere(&without, &[added]));
}
