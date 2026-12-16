use axum::{Json, Router, extract::Path, http::StatusCode, response::IntoResponse, routing::get};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

use super::{Directory, Scope, SourceError};

const ACCOUNT_PATH: &str = "/admin/directory/v1/users/{id}";

fn account(id: &str) -> Value {
    json!({
        "id": id,
        "customerId": "Cfixture",
        "isAdmin": true,
        "suspended": false,
        "archived": false,
        "isEnrolledIn2Sv": true,
        "isEnforcedIn2Sv": true
    })
}

fn scope(ids: &[&str]) -> Scope {
    Scope::new(
        "Cfixture".into(),
        ids.iter().map(ToString::to_string).collect(),
    )
    .unwrap()
}

pub(super) async fn directory_serving(app: Router) -> Directory {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(axum::serve(listener, app).into_future());
    Directory::with_endpoint(endpoint).unwrap()
}

#[tokio::test]
async fn bounds_provider_data_and_never_follows_redirects() {
    let app = Router::new()
        .route(
            ACCOUNT_PATH,
            get(async |Path(id): Path<String>| match id.as_str() {
                "1" => (StatusCode::FOUND, [("location", "/redirected")]).into_response(),
                "2" => (StatusCode::FORBIDDEN, "private fixture").into_response(),
                "3" => (StatusCode::TOO_MANY_REQUESTS, "private fixture").into_response(),
                "4" => format!("{}{}", account("4"), " ".repeat(4096)).into_response(),
                _ => panic!("unexpected account request"),
            }),
        )
        .route("/redirected", get(async || Json(account("1"))));
    let directory = directory_serving(app)
        .await
        .with_backoff_unit(std::time::Duration::from_millis(1));
    for (id, error) in [
        ("1", SourceError::Unavailable),
        ("2", SourceError::ScopeDenied),
        ("3", SourceError::RateLimited),
        ("4", SourceError::ResponseTooLarge),
    ] {
        assert_eq!(
            directory.collect(&scope(&[id]), "fixture-access").await,
            Err(error)
        );
    }
}

mod administrators {
    use std::collections::{BTreeMap, BTreeSet};

    use crate::google_workspace::admins::{self, Administrator, DifferenceKind};

    #[test]
    fn differences_never_change_the_roster_and_an_exclusion_covers_only_its_roles() {
        let admin = |id: &str, super_admin: bool, delegated: bool| Administrator {
            user_id: id.into(),
            super_admin,
            delegated,
            via_group: false,
        };
        let expected: BTreeSet<String> = ["1", "2"].map(String::from).into();
        let delegated_only = admins::Roles {
            delegated: true,
            ..admins::Roles::default()
        };
        // 8 was excluded as a delegated admin and still is one; 9 was excluded as a delegated
        // admin and now holds the super admin role; 7 was excluded after it held no role.
        let excluded: BTreeMap<String, admins::Roles> = [
            ("7".to_owned(), admins::Roles::default()),
            ("8".to_owned(), delegated_only),
            ("9".to_owned(), delegated_only),
        ]
        .into();
        let found = [
            admin("1", true, false),
            admin("3", true, false),
            admin("4", true, false),
            admin("7", false, true),
            admin("8", false, true),
            admin("9", true, true),
        ];
        let differences = admins::differences(&expected, &excluded, &found, |id| id == "4");
        let kinds: Vec<_> = differences
            .iter()
            .map(|difference| (difference.user_id.as_str(), difference.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("2", DifferenceKind::Removed),
                ("3", DifferenceKind::Unexpected),
                ("4", DifferenceKind::New),
                ("7", DifferenceKind::New),
                ("9", DifferenceKind::New),
            ]
        );
    }
}
