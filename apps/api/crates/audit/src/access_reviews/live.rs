//! Live reads run outside the write transaction. No credential or provider response leaves here.
use super::*;
use axum::Extension;
use open_compliance_aws::aws_connector;
use open_compliance_connectors::{
    ReviewIdentity,
    connector_contract::Provider,
    connector_inventory::{self, ConnectedFence},
};
use open_compliance_entra::entra;
use open_compliance_github::{
    github_routes,
    github_tests::{collect, evaluate::AccountKind},
};
use open_compliance_google::google_routes;
use open_compliance_okta::okta_connector;
use std::{sync::Arc, time::Duration};

pub(super) struct Connections {
    pub(super) google: Option<Extension<Arc<google_routes::Config>>>,
    pub(super) aws: Option<Extension<Arc<aws_connector::Config>>>,
    pub(super) okta: Option<Extension<Arc<okta_connector::Config>>>,
    pub(super) entra: Option<Extension<Arc<entra::Config>>>,
}

pub(super) fn provider(key: &str) -> Option<Provider> {
    Some(match key {
        "github" => Provider::Github,
        "aws" => Provider::Aws,
        "google_workspace" => Provider::GoogleWorkspace,
        "okta" => Provider::Okta,
        "entra" => Provider::Entra,
        _ => return None,
    })
}

async fn github(state: &AppState, workspace: &str) -> Option<Vec<ReviewIdentity>> {
    let connection = github_routes::connection(state).filter(|c| c.workspace() == workspace)?;
    let credentials = connection.credentials().ok()?;
    let (transport, _) = connection.verification_parts();
    let installation = transport.installation(&credentials).await.ok()?;
    let limit = Duration::from_secs(20);
    let (lists, owners) = tokio::join!(
        collect::two_factor_accounts(transport, &credentials, &installation, limit),
        collect::organization_owners(transport, &credentials, &installation, limit)
    );
    let owners: BTreeSet<_> = owners.ok()?.into_iter().map(|a| a.id).collect();
    let mut rows = Vec::new();
    for list in lists {
        let disabled = list
            .disabled
            .ok()
            .map(|accounts| accounts.into_iter().map(|a| a.id).collect::<BTreeSet<_>>());
        for account in list.all.ok()? {
            let role = match list.kind {
                AccountKind::OutsideCollaborators => "Outside collaborator",
                AccountKind::Members if owners.contains(&account.id) => "Owner",
                AccountKind::Members => "Member",
            };
            rows.push(ReviewIdentity {
                subject: Some(account.id.to_string()),
                account: account.login,
                roles: vec![role.to_owned()],
                mfa: disabled.as_ref().map(|ids| !ids.contains(&account.id)),
                ..Default::default()
            });
        }
    }
    Some(rows)
}

pub(super) struct Snapshot {
    provider: Provider,
    fence: Option<DateTime<Utc>>,
    fetched_at: DateTime<Utc>,
    rows: Vec<ReviewIdentity>,
}

impl Connections {
    async fn read(&self, state: &AppState, workspace: &str, source: Provider) -> Option<Snapshot> {
        let fence = {
            let mut db = state.pool.acquire().await.ok()?;
            match connector_inventory::connected_fence(&mut db, workspace, source)
                .await
                .ok()?
            {
                ConnectedFence::Disconnected => return None,
                ConnectedFence::Connected(at) => at,
            }
        };
        let rows = match source {
            Provider::Github => github(state, workspace).await?,
            Provider::Aws => {
                aws_connector::review_accounts(
                    self.aws.as_ref().filter(|c| c.workspace() == workspace)?,
                )
                .await?
            }
            Provider::GoogleWorkspace => {
                google_routes::review_accounts(
                    self.google
                        .as_ref()
                        .filter(|c| c.workspace() == workspace)?,
                    &state.pool,
                )
                .await?
            }
            Provider::Okta => {
                okta_connector::review_accounts(
                    self.okta.as_ref().filter(|c| c.workspace() == workspace)?,
                )
                .await?
            }
            Provider::Entra => {
                entra::review_accounts(self.entra.as_ref().filter(|c| c.workspace == workspace)?)
                    .await?
            }
            _ => return None,
        };
        let mut seen = BTreeSet::new();
        if rows.is_empty()
            || rows.iter().any(|r| {
                !seen.insert(&r.account)
                    || validation::single_line_text(&r.account, TEXT_MAX).as_ref()
                        != Some(&r.account)
                    || [&r.display_name, &r.email]
                        .into_iter()
                        .flatten()
                        .any(|v| validation::single_line_text(v, EMAIL_MAX).is_none())
                    || r.roles
                        .iter()
                        .any(|v| validation::single_line_text(v, TEXT_MAX).is_none())
            })
        {
            return None;
        }
        Some(Snapshot {
            provider: source,
            fence,
            fetched_at: Utc::now(),
            rows,
        })
    }

    pub(super) async fn fetch(
        &self,
        state: &AppState,
        workspace: &str,
        keys: &[String],
    ) -> (Vec<Snapshot>, Vec<String>) {
        let results = futures_util::future::join_all(keys.iter().map(|key| async move {
            tokio::time::timeout(
                Duration::from_secs(60),
                self.read(state, workspace, provider(key)?),
            )
            .await
            .ok()?
        }))
        .await;
        let mut snapshots = Vec::new();
        let mut failed = Vec::new();
        for (key, result) in keys.iter().zip(results) {
            if let Some(snapshot) = result {
                snapshots.push(snapshot)
            } else {
                failed.push(key.clone())
            }
        }
        (snapshots, failed)
    }
}

impl Snapshot {
    pub(super) async fn check(
        &self,
        db: &mut PgConnection,
        workspace: &str,
        failed: &mut Vec<String>,
    ) -> Result<(), AppError> {
        connector_inventory::lock_provider(db, workspace, self.provider)
            .await
            .map_err(errors::database_unavailable)?;
        if !connector_inventory::connected_since(db, workspace, self.provider, self.fence)
            .await
            .map_err(errors::database_unavailable)?
        {
            failed.push(self.provider.as_str().into());
        }
        Ok(())
    }

    pub(super) async fn freeze(
        self,
        db: &mut PgConnection,
        workspace: &str,
        id: i64,
    ) -> Result<(), AppError> {
        use open_compliance_github::github_tests::linked_people;
        let mut links = std::collections::BTreeMap::<String, Vec<String>>::new();
        if self.provider == Provider::Github {
            let settings = crate::test_settings::resolve(db, workspace, &linked_people::PARAMETERS)
                .await
                .map_err(errors::database_unavailable)?;
            for link in settings
                .names(linked_people::ACCOUNT_LINKS.key)
                .unwrap_or_default()
            {
                if let Some((login, email)) = link.trim().split_once(':') {
                    links
                        .entry(login.to_ascii_lowercase())
                        .or_default()
                        .push(email.to_ascii_lowercase());
                }
            }
        }
        // Preserve every match. Picking just one could allow another matching member
        // to decide their own access when the directory has ambiguous links.
        sqlx::query(
            "INSERT INTO access_review_accounts
              (workspace_id, review_id, provider, fetched_at, account, display_name, email,
               groups, mfa, last_activity, member_id, linked_members)
             SELECT $1, $2, $3, $4, r.account, r.display_name, r.email,
                    r.roles, r.mfa, r.last_activity, matched.ids[1], matched.ids
             FROM jsonb_to_recordset($5) AS r(account text, subject text, display_name text,
                  email text, roles text[], mfa boolean, last_activity timestamptz)
             CROSS JOIN LATERAL (
               SELECT ARRAY(
                 SELECT DISTINCT m.member_id FROM workspace_members m
                 LEFT JOIN workspace_member_profiles p USING(workspace_id, member_id)
                 LEFT JOIN oidc_identities i USING(workspace_id, member_id)
                 WHERE m.workspace_id = $1 AND (
                    lower(m.member_id) = lower(r.account)
                    OR i.subject IN (r.subject, r.account)
                    OR lower(i.subject) = lower(r.email)
                    OR lower(p.contact_email) IN (lower(r.email), lower(r.account))
                    OR ($6::jsonb -> lower(r.account)) ? lower(p.contact_email)
                    OR ($6::jsonb -> lower(r.account)) ? lower(i.subject)
                 ) ORDER BY m.member_id
               ) AS ids
             ) matched
             ORDER BY r.account",
        )
        .bind(workspace)
        .bind(id)
        .bind(self.provider.as_str())
        .bind(self.fetched_at)
        .bind(sqlx::types::Json(self.rows))
        .bind(sqlx::types::Json(links))
        .execute(db)
        .await
        .map_err(errors::database_input)?;
        Ok(())
    }
}
