//! Both existing sign-in paths apply the same workspace rule before committing a session.
use super::{Member, event, unauthorized};
use crate::{AppError, errors};
use sqlx::PgConnection;

pub async fn administrators(
    db: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Member>, AppError> {
    let mut members = sqlx::query_as::<_, Member>(concat!(
        "SELECT m.*, ",
        crate::profile_display_name_sql!("p"),
        " AS display_name FROM effective_workspace_members m
         LEFT JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 ORDER BY m.member_id"
    ))
    .bind(workspace)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)?;
    members.retain(Member::has_workspace_administration);
    Ok(members)
}

pub async fn check_fallback(
    db: &mut PgConnection,
    workspace: &str,
    member: &str,
    verified_email: Option<&str>,
) -> Result<(), AppError> {
    let policy = sqlx::query_as::<_, (String, bool)>(
        "SELECT s.recovery_member, s.enforced AND (saml_domain_matches(p.contact_email,s.domains)
            OR ($3::text IS NOT NULL AND saml_domain_matches($3,s.domains)))
         FROM workspace_saml s LEFT JOIN workspace_member_profiles p
         ON p.workspace_id=s.workspace_id AND p.member_id=$2
         WHERE s.workspace_id=$1 FOR UPDATE OF s",
    )
    .bind(workspace)
    .bind(member)
    .bind(verified_email)
    .fetch_optional(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    let Some((recovery, restricted)) = policy else {
        return Ok(());
    };
    if !restricted {
        return Ok(());
    }
    if recovery != member {
        return Err(unauthorized());
    }
    // The policy row serializes recovery sign-ins across replicas. Count only
    // committed uses, so invalid credentials cannot exhaust the recovery path.
    let retry = sqlx::query_scalar::<_, i64>(
        "SELECT ceil(extract(epoch FROM occurred_at + interval '15 minutes' - statement_timestamp()))::bigint
         FROM access_events WHERE workspace_id=$1 AND member_id=$2 AND kind='break_glass_sign_in'
           AND occurred_at > statement_timestamp() - interval '15 minutes'
         ORDER BY occurred_at DESC OFFSET 2 LIMIT 1",
    ).bind(workspace).bind(member).fetch_optional(&mut *db).await.map_err(errors::database_unavailable)?;
    if let Some(seconds) = retry {
        return Err(super::ended::rate_limited_error(seconds.max(1) as u64));
    }
    let admins = administrators(db, workspace).await?;
    let Some(actor) = admins.iter().find(|a| a.member_id == member) else {
        return Err(unauthorized());
    };
    event(db, workspace, member, "break_glass_sign_in", None)
        .await
        .map_err(errors::database_unavailable)?;
    let title = format!(
        "{} signed in using break-glass access",
        actor.display_name.as_deref().unwrap_or("An administrator")
    );
    for recipient in admins.iter().filter(|a| a.member_id != member) {
        sqlx::query("INSERT INTO in_app_notifications
            (workspace_id, recipient_member_id, category, event_kind, dedupe_key, title, actor_member_id,
             target_kind, target_id, target_title, link_path)
            VALUES ($1,$2,'engagement_access','break_glass_sign_in',gen_random_uuid()::text,$3,$4,
                    'member',$4,$3,'/settings/activity')")
        .bind(workspace).bind(recipient.member_id.as_str()).bind(&title).bind(member)
        .execute(&mut *db).await.map_err(errors::database_unavailable)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
    async fn domain_enforcement_only_exempts_the_designated_admin_and_alerts_the_others() {
        let pool = crate::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        let w = format!("saml-{}", &crate::access::random_token().unwrap()[..16]);
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO workspaces(id) VALUES ($1)")
            .bind(&w)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO workspace_members(workspace_id,member_id,role,presets)
            VALUES ($1,'owner','operator','{administrator}'),($1,'other','operator','{administrator}'),
                   ($1,'reader','reviewer','{}')")
            .bind(&w).execute(&mut *tx).await.unwrap();
        sqlx::query(
            "INSERT INTO workspace_member_profiles(workspace_id,member_id,contact_email)
            VALUES ($1,'owner','owner@example.org'),($1,'other','other@EXAMPLE.org')",
        )
        .bind(&w)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("INSERT INTO workspace_saml
            (workspace_id,revision,metadata_xml,email_attribute,name_attribute,domains,enforced,tested_at,recovery_member)
            VALUES ($1,'revision','unused','email','name',ARRAY['example.org'],true,now(),'owner')")
            .bind(&w).execute(&mut *tx).await.unwrap();
        assert!(check_fallback(&mut tx, &w, "other", None).await.is_err());
        assert!(
            check_fallback(&mut tx, &w, "reader", Some("a@example.org"))
                .await
                .is_err()
        );
        assert!(check_fallback(&mut tx, &w, "reader", None).await.is_err());
        sqlx::query(
            "INSERT INTO workspace_member_profiles(workspace_id, member_id, contact_email)
            VALUES ($1,'reader','a@other.example.org')",
        )
        .bind(&w)
        .execute(&mut *tx)
        .await
        .unwrap();
        check_fallback(&mut tx, &w, "reader", Some("a@other.example.org"))
            .await
            .unwrap();
        for (enforced, domain) in [
            (false, "example.org"),
            (true, "elsewhere.org"),
            (true, "example.org"),
        ] {
            sqlx::query("UPDATE workspace_saml SET enforced=$2, domains=ARRAY[$3::text] WHERE workspace_id=$1")
                .bind(&w).bind(enforced).bind(domain).execute(&mut *tx).await.unwrap();
            check_fallback(&mut tx, &w, "owner", None).await.unwrap();
        }
        for _ in 0..2 {
            check_fallback(&mut tx, &w, "owner", None).await.unwrap();
        }
        assert!(check_fallback(&mut tx, &w, "owner", None).await.is_err());
        let alerts: Vec<String> = sqlx::query_scalar(
            "SELECT recipient_member_id FROM in_app_notifications
            WHERE workspace_id=$1 AND event_kind='break_glass_sign_in' AND actor_member_id='owner'",
        )
        .bind(&w)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        assert_eq!(alerts, ["other", "other", "other"]);
        let logged: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_events WHERE workspace_id=$1
            AND kind='break_glass_sign_in' AND member_id='owner'",
        )
        .bind(&w)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(logged, 3);
        tx.rollback().await.unwrap();
    }
}
