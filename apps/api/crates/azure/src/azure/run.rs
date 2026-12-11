//! One run: get a short-lived token, read each configured subscription and record one check
//! per test and subscription, then record the run and connection health.

use chrono::Utc;
use sqlx::{PgConnection, PgPool};

use super::{
    Config,
    auth::{self, AuthError},
    collect::{self, GraphUserCache, Refusal, Snapshot, Subscription},
    groups::{GroupContext, GroupDirectory, GroupRun},
    rules::{self, EssentialEightSettings},
    schedule::{self, Claim, Renewal},
    source::{Arm, Fetch, SourceError},
};
use crate::connector_contract::{
    CheckResult, CoverageReason, Provider,
    health::{self, HealthChange, HealthState},
    store,
};

/// How the run ended, for the run record and health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub(crate) subscriptions: usize,
    /// The first coverage gap seen, if any.
    pub(crate) gap: Option<CoverageReason>,
    /// Whether Azure refused the credential before anything was read.
    pub refused: bool,
    /// Whether the connector was disconnected during the run, so nothing was stored.
    pub disconnected: bool,
}

impl Summary {
    pub fn complete(&self) -> bool {
        self.gap.is_none() && !self.refused && !self.disconnected
    }

    pub(crate) fn health(&self) -> HealthChange {
        if self.refused {
            HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            }
        } else if let Some(reason) = self.gap {
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(reason),
            }
        } else {
            HealthChange {
                state: HealthState::Verified,
                reason: None,
            }
        }
    }
}

/// Why a run stopped without recording how it ended.
#[derive(Debug)]
pub enum RunError {
    /// The run was closed as incomplete while it read, because its lease ran out. It records
    /// nothing: the run that replaced it owns the results.
    Closed,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for RunError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// A run's hold on its record: the run renews its lease after each subscription it reads, for
/// as long as the connector is connected and unchanged since its claim.
#[derive(Clone, Copy)]
pub struct Lease<'a> {
    pub pool: &'a PgPool,
    pub claim: &'a Claim,
}

/// Every check of one run, before it is stored. With a lease, the run renews it after each
/// subscription and stops once the run was closed. When the connector was disconnected during
/// the run, it reads no further subscription and returns what it read; the run then records as
/// disconnected and stores none of it.
#[cfg(any(test, feature = "test-support"))]
pub async fn collect(
    fetch: &impl Fetch,
    config: &Config,
    lease: Option<Lease<'_>>,
) -> Result<Vec<CheckResult>, RunError> {
    collect_with(
        fetch,
        config,
        &EssentialEightSettings::defaults(),
        lease,
        GroupContext::NotConfigured,
    )
    .await
}

/// Every check of one run using supplied Essential Eight test settings, for tests that do not
/// run against Postgres.
#[cfg(any(test, feature = "test-support"))]
pub async fn collect_with_settings(
    fetch: &impl Fetch,
    config: &Config,
    e8_settings: &EssentialEightSettings,
    lease: Option<Lease<'_>>,
) -> Result<Vec<CheckResult>, RunError> {
    collect_with(
        fetch,
        config,
        e8_settings,
        lease,
        GroupContext::NotConfigured,
    )
    .await
}

/// Resolves all 12 parameterized Azure Essential Eight rules' test settings once before network
/// calls start, releasing the database connection immediately afterward.
async fn resolve_e8_settings(
    pool: &PgPool,
    workspace: &str,
) -> Result<EssentialEightSettings, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    EssentialEightSettings::resolve(&mut connection, workspace).await
}

/// Every check of one run, with optional Microsoft Entra ID group membership resolution.
async fn collect_with(
    fetch: &impl Fetch,
    config: &Config,
    e8_settings: &EssentialEightSettings,
    lease: Option<Lease<'_>>,
    groups: GroupContext<'_>,
) -> Result<Vec<CheckResult>, RunError> {
    let mut results = Vec::new();
    let mut graph_cache = GraphUserCache::default();
    let mut group_run = GroupRun::new(groups);
    for id in &config.subscriptions {
        let started_at = Utc::now();
        let snapshot = collect::snapshot_for_run(
            fetch,
            id,
            &config.tenant_id,
            e8_settings,
            started_at,
            &mut graph_cache,
            &mut group_run,
            &config.subscriptions,
        )
        .await;
        results.extend(rules::results(
            &config.workspace,
            &snapshot,
            &config.parameters,
            e8_settings,
            started_at,
            Utc::now(),
        ));
        if let Some(lease) = lease {
            match schedule::renew_lease(lease.pool, &config.workspace, lease.claim).await? {
                Renewal::Renewed => fetch.renew_deadline(),
                Renewal::Closed => return Err(RunError::Closed),
                Renewal::Disconnected => break,
            }
        }
    }
    Ok(results)
}

/// Determines whether Microsoft Entra ID group resolution is available for `workspace`,
/// respecting both configuration and whether Entra ID is disconnected on the Connectors screen.
async fn entra_group_context<'a>(
    pool: &PgPool,
    workspace: &'a str,
    directory: Option<&'a dyn GroupDirectory>,
) -> Result<GroupContext<'a>, sqlx::Error> {
    let Some(directory) = directory.filter(|dir| dir.tenant_for(workspace).is_some()) else {
        return Ok(GroupContext::NotConfigured);
    };
    let disconnected = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM connector_inventory
                        WHERE workspace_id = $1 AND provider = $2 AND disconnected_at IS NOT NULL)",
    )
    .bind(workspace)
    .bind(Provider::Entra.as_str())
    .fetch_one(pool)
    .await?;
    if disconnected {
        Ok(GroupContext::Disconnected)
    } else {
        Ok(GroupContext::Connected {
            directory,
            workspace,
        })
    }
}

/// The checks of a run whose token could not be had: every test of every subscription is
/// insufficient evidence and names why. A refused or unreadable credential records the same
/// `MissingPermission` reason that connector health records alongside `HealthState::Revoked`.
pub fn unread(config: &Config, error: AuthError) -> Vec<CheckResult> {
    unread_with_settings(config, error, &EssentialEightSettings::defaults())
}

/// [`unread`] using the workspace's resolved Essential Eight settings so `@2` judged records
/// carry conforming settings and replayable `Unreadable` inputs.
pub(crate) fn unread_with_settings(
    config: &Config,
    error: AuthError,
    e8_settings: &EssentialEightSettings,
) -> Vec<CheckResult> {
    let source_error = match error {
        AuthError::Unreadable | AuthError::Refused => SourceError::PermissionDenied,
        AuthError::Unavailable => SourceError::Unavailable,
        AuthError::ResponseTooLarge => SourceError::ResponseTooLarge,
    };
    let now = Utc::now();
    config
        .subscriptions
        .iter()
        .flat_map(|id| {
            let snapshot = Snapshot::refused(
                Subscription {
                    id: id.clone(),
                    name: id.clone(),
                },
                Refusal::Unreadable(source_error),
            );
            rules::results(
                &config.workspace,
                &snapshot,
                &config.parameters,
                e8_settings,
                now,
                now,
            )
        })
        .collect()
}

async fn record(connection: &mut PgConnection, workspace: &str, results: &[CheckResult]) {
    for result in results {
        if let Err(error) = store::record(&mut *connection, workspace, result).await {
            tracing::warn!(rule = result.collection().rule.id, %error, "Azure check was not stored");
        }
    }
}

/// Runs the tests once for the configured subscriptions and records the run, checks and
/// health. A run that cannot read records insufficient evidence; it never stops the schedule.
#[cfg(any(test, feature = "test-support"))]
pub async fn execute(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    claim: &Claim,
) -> Result<Summary, RunError> {
    execute_with_groups(pool, config, client, claim, None).await
}

/// Runs the tests once with optional Microsoft Entra ID group membership resolution and records
/// the run, checks and health. A Graph token refusal or outage never aborts the ARM run.
pub(crate) async fn execute_with_groups(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    claim: &Claim,
    entra_groups: Option<&dyn GroupDirectory>,
) -> Result<Summary, RunError> {
    let lease = Lease { pool, claim };
    let e8_settings = resolve_e8_settings(pool, &config.workspace).await?;
    let (results, refused) = match auth::token(client, &config.tenant_id, &config.credentials).await
    {
        Ok(arm_token) => {
            let graph_token =
                auth::graph_token(client, &config.tenant_id, &config.credentials).await;
            let groups = if e8_settings.approved_backup_admins_configured()
                || e8_settings.approved_log_admins_configured()
            {
                entra_group_context(pool, &config.workspace, entra_groups).await?
            } else {
                GroupContext::NotConfigured
            };
            (
                collect_with(
                    &Arm::with_graph(client.clone(), arm_token, graph_token),
                    config,
                    &e8_settings,
                    Some(lease),
                    groups,
                )
                .await?,
                false,
            )
        }
        Err(error) => (
            unread_with_settings(config, error, &e8_settings),
            matches!(error, AuthError::Unreadable | AuthError::Refused),
        ),
    };
    record_run(pool, config, claim, &results, refused).await
}

/// Runs the tests once against a supplied [`Fetch`] (such as recorded responses in tests) using
/// real Postgres lease renewal, Entra connector disconnect lookup and result persistence.
#[cfg(any(test, feature = "test-support"))]
pub async fn execute_with_fetch(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    fetch: &impl Fetch,
    entra_groups: Option<&dyn GroupDirectory>,
) -> Result<Summary, RunError> {
    let lease = Lease { pool, claim };
    let e8_settings = resolve_e8_settings(pool, &config.workspace).await?;
    let groups = if e8_settings.approved_backup_admins_configured()
        || e8_settings.approved_log_admins_configured()
    {
        entra_group_context(pool, &config.workspace, entra_groups).await?
    } else {
        GroupContext::NotConfigured
    };
    let results = collect_with(fetch, config, &e8_settings, Some(lease), groups).await?;
    record_run(pool, config, claim, &results, false).await
}

/// Stores the checks of a run, finishes the run and records health, in one transaction that
/// first holds the connector's inventory row and then the run's own row. When the connector
/// was disconnected since the run started, even if it was reconnected, the run finishes
/// incomplete and stores no check and no health. A run that was closed meanwhile stores
/// nothing at all.
pub async fn record_run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    results: &[CheckResult],
    refused: bool,
) -> Result<Summary, RunError> {
    let mut tx = pool.begin().await?;
    let connected = schedule::connected_since(&mut tx, &config.workspace, claim).await?;
    if !unfinished(&mut tx, &config.workspace, claim.id).await? {
        return Err(RunError::Closed);
    }
    let summary = if connected {
        record(&mut tx, &config.workspace, results).await;
        Summary {
            subscriptions: config.subscriptions.len(),
            gap: rules::first_gap(results),
            refused,
            disconnected: false,
        }
    } else {
        Summary {
            subscriptions: config.subscriptions.len(),
            gap: None,
            refused: false,
            disconnected: true,
        }
    };
    finish(&mut tx, config, claim.id, &summary).await?;
    tx.commit().await?;
    Ok(summary)
}

/// Whether the run is still unfinished, holding its row until the caller's transaction ends.
async fn unfinished(
    connection: &mut PgConnection,
    workspace: &str,
    run: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM azure_runs
         WHERE workspace_id = $1 AND id = $2 AND finished_at IS NULL FOR UPDATE",
    )
    .bind(workspace)
    .bind(run)
    .fetch_optional(connection)
    .await
    .map(|row| row.is_some())
}

async fn finish(
    tx: &mut PgConnection,
    config: &Config,
    run_id: i64,
    summary: &Summary,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE azure_runs SET finished_at = statement_timestamp(), subscriptions = $3, complete = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&config.workspace)
    .bind(run_id)
    .bind(i32::try_from(summary.subscriptions).unwrap_or(i32::MAX))
    .bind(summary.complete())
    .execute(&mut *tx)
    .await?;
    if !summary.disconnected {
        health::record_change(
            &mut *tx,
            &config.workspace,
            Provider::Azure,
            summary.health(),
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, HashMap},
        sync::Mutex,
    };

    use serde_json::{Value, json};

    use super::*;
    use crate::{
        azure::{
            Credentials, Parameters,
            groups::{BoxFuture, GroupMember, GroupMemberKind, GroupMembers, GroupResolutionError},
            rules::{critical, essential_eight},
            source::RESOURCE_MANAGER,
        },
        connector_contract::{CoverageReason, CoverageState, Outcome, RuleIdentity},
    };

    const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
    const SUB_1: &str = "11111111-1111-4111-8111-111111111111";
    const SUB_2: &str = "22222222-2222-4222-8222-222222222222";
    const GROUP_1: &str = "aaaa1111-1111-4111-8111-111111111111";
    const GROUP_2: &str = "bbbb2222-2222-4222-8222-222222222222";
    const ADMIN_USER: &str = "cccc3333-3333-4333-8333-333333333333";
    const SECOND_USER: &str = "dddd4444-4444-4444-8444-444444444444";
    const UNAPPROVED_USER: &str = "eeee5555-5555-4555-8555-555555555555";
    const OWNER_ROLE_GUID: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    const BACKUP_OPERATOR_ROLE_GUID: &str = "00c29273-979b-4161-815c-10b084fb9324";

    struct MultiSubFetch {
        arm: HashMap<String, Result<Value, SourceError>>,
        graph: HashMap<String, Result<Value, SourceError>>,
        graph_requests: Mutex<Vec<String>>,
    }

    impl MultiSubFetch {
        fn new() -> Self {
            let mut fetch = Self {
                arm: HashMap::new(),
                graph: HashMap::new(),
                graph_requests: Mutex::new(Vec::new()),
            };
            for (sub, name) in [(SUB_1, "Sub One"), (SUB_2, "Sub Two")] {
                fetch.arm.insert(
                    format!(
                        "{RESOURCE_MANAGER}/subscriptions/{sub}?api-version={}",
                        collect::SUBSCRIPTIONS_API
                    ),
                    Ok(json!({
                        "subscriptionId": sub,
                        "displayName": name,
                        "tenantId": TENANT,
                        "state": "Enabled"
                    })),
                );
                fetch.arm.insert(
                    format!(
                        "{RESOURCE_MANAGER}/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions?api-version={}",
                        collect::PERMISSIONS_API
                    ),
                    Ok(json!({
                        "value": [{
                            "id": format!("/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"),
                            "name": OWNER_ROLE_GUID,
                            "properties": { "roleName": "Owner", "type": "BuiltInRole" }
                        }]
                    })),
                );
            }
            fetch
        }

        fn add_dpv(&mut self, sub: &str, vault_name: &str, assignments: Value) {
            let vault_id = format!(
                "/subscriptions/{sub}/resourceGroups/rg-bkp/providers/Microsoft.DataProtection/backupVaults/{vault_name}"
            );
            self.arm.insert(
                format!(
                    "{RESOURCE_MANAGER}/subscriptions/{sub}/providers/Microsoft.DataProtection/backupVaults?api-version={}",
                    collect::DATA_PROTECTION_API
                ),
                Ok(json!({
                    "value": [{
                        "id": vault_id,
                        "name": vault_name,
                        "properties": {}
                    }]
                })),
            );
            self.arm.insert(
                collect::vault_role_assignments_url(&vault_id),
                Ok(json!({ "value": assignments })),
            );
        }

        fn set_all_role_assignments(&mut self, sub: &str, assignments: Value) {
            self.arm.insert(
                collect::subscription_all_role_assignments_url(sub),
                Ok(json!({ "value": assignments })),
            );
        }

        fn set_graph_user(&mut self, principal_id: &str, response: Result<Value, SourceError>) {
            self.graph
                .insert(collect::graph_user_url(principal_id), response);
        }

        fn graph_requests(&self) -> Vec<String> {
            self.graph_requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl Fetch for MultiSubFetch {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.arm
                .get(&url)
                .cloned()
                .unwrap_or_else(|| Ok(json!({ "value": [] })))
        }

        async fn post_resource_graph(&self, _body: Value) -> Result<Value, SourceError> {
            Ok(json!({ "data": [] }))
        }

        async fn get_graph(&self, url: String) -> Result<Value, SourceError> {
            self.graph_requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(url.clone());
            self.graph
                .get(&url)
                .cloned()
                .unwrap_or(Err(SourceError::NotFound))
        }
    }

    struct CountingGroupDirectory {
        groups: HashMap<String, GroupMembers>,
        batches: Mutex<Vec<Vec<String>>>,
    }

    impl CountingGroupDirectory {
        fn new() -> Self {
            Self {
                groups: HashMap::new(),
                batches: Mutex::new(Vec::new()),
            }
        }

        fn set(&mut self, group_id: &str, members: GroupMembers) {
            self.groups
                .insert(group_id.trim().to_ascii_lowercase(), members);
        }

        fn batches(&self) -> Vec<Vec<String>> {
            self.batches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl GroupDirectory for CountingGroupDirectory {
        fn tenant_for(&self, workspace: &str) -> Option<&str> {
            (workspace == "northwind").then_some(TENANT)
        }

        fn resolve_groups<'a>(
            &'a self,
            _workspace: &'a str,
            group_ids: &'a [String],
        ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
            self.batches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(group_ids.to_vec());
            let mut out = BTreeMap::new();
            for group_id in group_ids {
                let norm = group_id.trim().to_ascii_lowercase();
                if let Some(members) = self.groups.get(&norm) {
                    out.insert(norm, members.clone());
                }
            }
            Box::pin(async move { out })
        }
    }

    fn two_sub_config(parameters: Parameters) -> Config {
        Config {
            workspace: "northwind".to_owned(),
            tenant_id: TENANT.to_owned(),
            subscriptions: vec![SUB_1.to_owned(), SUB_2.to_owned()],
            credentials: Credentials::AzureCli,
            parameters,
        }
    }

    fn find_sub_rule<'a>(
        results: &'a [CheckResult],
        sub: &str,
        rule: RuleIdentity,
    ) -> &'a CheckResult {
        results
            .iter()
            .find(|result| {
                result.collection().target.id == sub && result.collection().rule.id == rule.id
            })
            .unwrap_or_else(|| panic!("missing result for {sub} / {}", rule.id))
    }

    fn group_assignment(sub: &str, name: &str, group_id: &str) -> Value {
        json!({
            "name": name,
            "properties": {
                "principalId": group_id,
                "principalType": "Group",
                "roleDefinitionId": format!(
                    "/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{BACKUP_OPERATOR_ROLE_GUID}"
                ),
                "scope": format!("/subscriptions/{sub}")
            }
        })
    }

    #[tokio::test]
    async fn collect_with_skips_entra_group_resolution_when_approved_backup_admins_unset() {
        let mut fetch = MultiSubFetch::new();
        let g1 = group_assignment(SUB_1, "g1", GROUP_1);
        let g2 = group_assignment(SUB_2, "g2", GROUP_1);
        fetch.add_dpv(SUB_1, "dpv-1", json!([g1]));
        fetch.add_dpv(SUB_2, "dpv-2", json!([g2]));

        let mut dir = CountingGroupDirectory::new();
        dir.set(
            GROUP_1,
            GroupMembers::failed(GroupResolutionError::ReadFailed(
                SourceError::PermissionDenied,
            )),
        );

        let config = two_sub_config(Parameters::default());
        let e8_settings = EssentialEightSettings::defaults();
        assert!(!e8_settings.approved_backup_admins_configured());

        let results = collect_with(
            &fetch,
            &config,
            &e8_settings,
            None,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await
        .unwrap();

        assert!(
            dir.batches().is_empty(),
            "group directory must not be called when approved_backup_admin_principals is unset"
        );
        assert_eq!(rules::first_gap(&results), None);
        for sub in [SUB_1, SUB_2] {
            let check = find_sub_rule(&results, sub, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
            assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
            assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
            assert_eq!(
                check.collection().coverage.reasons(),
                &[CoverageReason::SettingNotSet]
            );
        }
    }

    #[tokio::test]
    async fn collect_with_activates_entra_group_resolution_when_approved_backup_admins_is_none() {
        let mut fetch = MultiSubFetch::new();
        let g1 = group_assignment(SUB_1, "g1", GROUP_1);
        fetch.add_dpv(SUB_1, "dpv-1", json!([g1]));

        let mut dir = CountingGroupDirectory::new();
        dir.set(
            GROUP_1,
            GroupMembers::resolved(vec![GroupMember {
                id: ADMIN_USER.to_owned(),
                kind: GroupMemberKind::User,
                display_name: Some("Backup Admin".to_owned()),
            }]),
        );

        let config = two_sub_config(Parameters::default());
        let e8_settings = EssentialEightSettings::defaults().with_no_approved_backup_admins();
        assert!(e8_settings.approved_backup_admins_configured());

        let results = collect_with(
            &fetch,
            &config,
            &e8_settings,
            None,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await
        .unwrap();

        assert_eq!(
            dir.batches(),
            vec![vec![GROUP_1.to_owned()]],
            "State::None must activate Entra group resolution so every group member is judged against an empty approved set"
        );
        assert_eq!(
            find_sub_rule(&results, SUB_1, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
            Outcome::Failed
        );
    }

    #[tokio::test]
    async fn collect_with_reuses_entra_groups_across_two_subscriptions() {
        let mut fetch = MultiSubFetch::new();
        let g1 = group_assignment(SUB_1, "g1", GROUP_1);
        fetch.add_dpv(SUB_1, "dpv-1", json!([g1]));
        fetch.add_dpv(
            SUB_2,
            "dpv-2",
            json!([
                group_assignment(SUB_2, "g1-sub2", GROUP_1),
                group_assignment(SUB_2, "g2-sub2", GROUP_2),
            ]),
        );

        let mut dir = CountingGroupDirectory::new();
        let approved = GroupMembers::resolved(vec![GroupMember {
            id: ADMIN_USER.to_owned(),
            kind: GroupMemberKind::User,
            display_name: Some("Backup Admin".to_owned()),
        }]);
        dir.set(GROUP_1, approved.clone());
        dir.set(GROUP_2, approved);

        let config = two_sub_config(Parameters::default());
        let e8_settings =
            EssentialEightSettings::defaults().with_approved_backup_admins(&[ADMIN_USER]);
        let results = collect_with(
            &fetch,
            &config,
            &e8_settings,
            None,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await
        .unwrap();

        assert_eq!(
            dir.batches(),
            vec![vec![GROUP_1.to_owned()], vec![GROUP_2.to_owned()]],
            "GROUP_1 must be reused from sub 1 cache rather than re-fetched in sub 2"
        );
        for sub in [SUB_1, SUB_2] {
            let check = find_sub_rule(&results, sub, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
            assert_eq!(check.outcome(), Outcome::Passed);
            assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
        }
    }

    #[tokio::test]
    async fn collect_with_stops_entra_groups_on_403_401_429_and_continues_on_404() {
        for (err, expected_reason) in [
            (
                SourceError::PermissionDenied,
                CoverageReason::MissingPermission,
            ),
            (
                SourceError::CredentialExpired,
                CoverageReason::SourceUnavailable,
            ),
            (SourceError::RateLimited, CoverageReason::RateLimit),
        ] {
            let mut fetch = MultiSubFetch::new();
            // Sub 1 has a direct unapproved principal PLUS GROUP_1 failing -> Failed + Partial.
            fetch.add_dpv(
                SUB_1,
                "dpv-1",
                json!([
                    {
                        "name": "direct-unapproved",
                        "properties": {
                            "principalId": UNAPPROVED_USER,
                            "principalType": "User",
                            "roleDefinitionId": format!(
                                "/subscriptions/{SUB_1}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"
                            ),
                            "scope": format!("/subscriptions/{SUB_1}")
                        }
                    },
                    group_assignment(SUB_1, "g1", GROUP_1),
                ]),
            );
            // Sub 2 only has GROUP_2 -> must skip directory lookup and stay InsufficientEvidence.
            let g2 = group_assignment(SUB_2, "g2", GROUP_2);
            fetch.add_dpv(SUB_2, "dpv-2", json!([g2]));

            let mut dir = CountingGroupDirectory::new();
            dir.set(
                GROUP_1,
                GroupMembers::failed(GroupResolutionError::ReadFailed(err)),
            );
            dir.set(
                GROUP_2,
                GroupMembers::resolved(vec![GroupMember {
                    id: ADMIN_USER.to_owned(),
                    kind: GroupMemberKind::User,
                    display_name: None,
                }]),
            );

            let config = two_sub_config(Parameters::default());
            let e8_settings =
                EssentialEightSettings::defaults().with_approved_backup_admins(&[ADMIN_USER]);
            let results = collect_with(
                &fetch,
                &config,
                &e8_settings,
                None,
                GroupContext::Connected {
                    directory: &dir,
                    workspace: "northwind",
                },
            )
            .await
            .unwrap();

            assert_eq!(
                dir.batches(),
                vec![vec![GROUP_1.to_owned()]],
                "remaining Entra group lookups in sub 2 must stop after {err:?}"
            );
            let sub1 = find_sub_rule(&results, SUB_1, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
            assert_eq!(sub1.outcome(), Outcome::Failed);
            assert_eq!(sub1.collection().coverage.state(), CoverageState::Partial);
            assert_eq!(sub1.collection().coverage.reasons(), [expected_reason]);

            let sub2 = find_sub_rule(&results, SUB_2, essential_eight::BACKUP_VAULT_RBAC_CONTROLS);
            assert_eq!(sub2.outcome(), Outcome::InsufficientEvidence);
            assert_eq!(sub2.collection().coverage.state(), CoverageState::Unknown);
            assert_eq!(sub2.collection().coverage.reasons(), [expected_reason]);
        }

        // 404 NotFound on GROUP_1 in sub 1 must NOT stop GROUP_2 lookup in sub 2.
        let mut fetch = MultiSubFetch::new();
        let g1 = group_assignment(SUB_1, "g1", GROUP_1);
        let g2 = group_assignment(SUB_2, "g2", GROUP_2);
        fetch.add_dpv(SUB_1, "dpv-1", json!([g1]));
        fetch.add_dpv(SUB_2, "dpv-2", json!([g2]));

        let mut dir = CountingGroupDirectory::new();
        dir.set(
            GROUP_1,
            GroupMembers::failed(GroupResolutionError::ReadFailed(SourceError::NotFound)),
        );
        dir.set(
            GROUP_2,
            GroupMembers::resolved(vec![GroupMember {
                id: ADMIN_USER.to_owned(),
                kind: GroupMemberKind::User,
                display_name: None,
            }]),
        );

        let config = two_sub_config(Parameters::default());
        let e8_settings =
            EssentialEightSettings::defaults().with_approved_backup_admins(&[ADMIN_USER]);
        let results = collect_with(
            &fetch,
            &config,
            &e8_settings,
            None,
            GroupContext::Connected {
                directory: &dir,
                workspace: "northwind",
            },
        )
        .await
        .unwrap();

        assert_eq!(
            dir.batches(),
            vec![vec![GROUP_1.to_owned()], vec![GROUP_2.to_owned()]]
        );
        assert_eq!(
            find_sub_rule(&results, SUB_1, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            find_sub_rule(&results, SUB_2, essential_eight::BACKUP_VAULT_RBAC_CONTROLS).outcome(),
            Outcome::Passed
        );
    }

    #[tokio::test]
    async fn collect_with_reuses_graph_users_and_stops_across_two_subscriptions() {
        let user_role = |sub: &str, name: &str, principal_id: &str| {
            json!({
                "id": format!("/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments/{name}"),
                "name": name,
                "properties": {
                    "principalId": principal_id,
                    "principalType": "User",
                    "roleDefinitionId": format!(
                        "/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE_GUID}"
                    ),
                    "scope": format!("/subscriptions/{sub}")
                }
            })
        };

        let mut fetch = MultiSubFetch::new();
        fetch.set_all_role_assignments(SUB_1, json!([user_role(SUB_1, "o1", ADMIN_USER)]));
        fetch.set_all_role_assignments(
            SUB_2,
            json!([
                user_role(SUB_2, "o1", ADMIN_USER),
                user_role(SUB_2, "o2", SECOND_USER),
            ]),
        );
        fetch.set_graph_user(
            ADMIN_USER,
            Ok(json!({
                "id": ADMIN_USER,
                "userPrincipalName": "admin@northwind.example",
                "userType": "Member",
                "accountEnabled": true
            })),
        );
        fetch.set_graph_user(
            SECOND_USER,
            Ok(json!({
                "id": SECOND_USER,
                "userPrincipalName": "second@northwind.example",
                "userType": "Member",
                "accountEnabled": true
            })),
        );

        let config = two_sub_config(Parameters::default());
        let e8_settings = EssentialEightSettings::defaults();
        let results = collect_with(
            &fetch,
            &config,
            &e8_settings,
            None,
            GroupContext::NotConfigured,
        )
        .await
        .unwrap();
        assert_eq!(
            fetch.graph_requests(),
            vec![
                collect::graph_user_url(ADMIN_USER),
                collect::graph_user_url(SECOND_USER),
            ],
            "ADMIN_USER Graph lookup must be reused across sub 1 and sub 2"
        );
        for sub in [SUB_1, SUB_2] {
            assert_eq!(
                find_sub_rule(&results, sub, critical::RBAC_NO_GUEST_OWNERS).outcome(),
                Outcome::Passed
            );
            assert_eq!(
                find_sub_rule(&results, sub, critical::RBAC_NO_DISABLED_ACCOUNTS).outcome(),
                Outcome::Passed
            );
        }

        // Tenant-wide Graph failure (403) in sub 1 stops Graph lookups in sub 2.
        let mut fetch = MultiSubFetch::new();
        fetch.set_all_role_assignments(SUB_1, json!([user_role(SUB_1, "o1", ADMIN_USER)]));
        fetch.set_all_role_assignments(SUB_2, json!([user_role(SUB_2, "o2", SECOND_USER)]));
        fetch.set_graph_user(ADMIN_USER, Err(SourceError::PermissionDenied));
        fetch.set_graph_user(
            SECOND_USER,
            Ok(json!({
                "id": SECOND_USER,
                "userPrincipalName": "second@northwind.example",
                "userType": "Member",
                "accountEnabled": true
            })),
        );

        let results = collect_with(
            &fetch,
            &config,
            &e8_settings,
            None,
            GroupContext::NotConfigured,
        )
        .await
        .unwrap();
        assert_eq!(
            fetch.graph_requests(),
            vec![collect::graph_user_url(ADMIN_USER)],
            "Graph 403 in sub 1 must stop Graph lookups in sub 2"
        );
        assert_eq!(
            find_sub_rule(&results, SUB_2, critical::RBAC_NO_GUEST_OWNERS).outcome(),
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            find_sub_rule(&results, SUB_2, critical::RBAC_NO_DISABLED_ACCOUNTS).outcome(),
            Outcome::InsufficientEvidence
        );
    }
}
