use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::access::{self, Role};

async fn person(pool: &PgPool, workspace: &str, member: Option<&str>) -> Value {
    sqlx::query_scalar::<_, Option<Value>>(&format!(
        "SELECT {}",
        person_json("$1::text", "$2::text")
    ))
    .bind(workspace)
    .bind(member)
    .fetch_one(pool)
    .await
    .unwrap()
    .unwrap_or(Value::Null)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn people_are_named_from_their_own_workspace_only() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    for (space, member, role) in [
        (&workspace, "named", Role::Operator),
        (&workspace, "unnamed", Role::Reviewer),
        (&workspace, "former", Role::Tester),
        (&other_workspace, "named", Role::Operator),
        (&other_workspace, "elsewhere", Role::Operator),
    ] {
        access::issue_code(&pool, space, member, role, None)
            .await
            .unwrap();
    }
    access::revoke(&pool, &workspace, "former").await.unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'named', 'Priya Shah'), ($1, 'former', 'Marco Alvarez'),
                ($2, 'named', 'Someone Else'), ($2, 'unnamed', 'Daniel Okafor'),
                ($2, 'elsewhere', 'Lena Fischer')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(&workspace)
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();

    for (member, expected) in [
        (
            Some("named"),
            json!({"id":"named","displayName":"Priya Shah","active":true}),
        ),
        (
            Some("unnamed"),
            json!({"id":"unnamed","displayName":"","active":true}),
        ),
        (
            Some("former"),
            json!({"id":"former","displayName":"Marco Alvarez","active":false}),
        ),
        (
            Some("elsewhere"),
            json!({"id":"elsewhere","displayName":"","active":false}),
        ),
        (None, Value::Null),
    ] {
        assert_eq!(
            person(&pool, &workspace, member).await,
            expected,
            "{member:?}"
        );
    }
    let named: PersonRef =
        serde_json::from_value(person(&pool, &other_workspace, Some("named")).await).unwrap();
    assert_eq!(named.display_name, "Someone Else");
}
