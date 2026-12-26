//! One inventory of ciphertext and authenticated context for recovery and rotation.
//! Only compile-time identifiers and SQL expressions may enter these queries.
use open_compliance_connectors::saved_settings::WORKSPACE_AAD;
use open_compliance_core::server_secret::Purpose;
use sqlx::PgConnection;

pub(super) struct SealedRecord {
    pub purpose: Purpose,
    pub aad: Vec<u8>,
    pub sealed: Vec<u8>,
    pub location: String,
}

pub(super) struct Column {
    pub table: &'static str,
    pub name: &'static str,
    purpose: Purpose,
    context: &'static [&'static str],
}

const fn column(
    table: &'static str,
    name: &'static str,
    purpose: Purpose,
    context: &'static [&'static str],
) -> Column {
    Column {
        table,
        name,
        purpose,
        context,
    }
}

use Purpose::*;
pub(super) const COLUMNS: &[Column] = &[
    column(
        "document_seal_keys",
        "sealed_private_key",
        DocumentSealKey,
        &["workspace_id", "public_key"],
    ),
    column(
        "handoff_signing_keys",
        "sealed_private_key",
        HandoffSigningKey,
        &["workspace_id", "public_key"],
    ),
    column(
        "handoff_signing_keys",
        "ml_dsa_sealed_private_key",
        HandoffSigningKey,
        &["workspace_id", "ml_dsa_public_key"],
    ),
    column(
        "google_workspace_grants",
        "sealed_refresh_token",
        GoogleRefreshToken,
        &["workspace_id", "connection_id"],
    ),
    column(
        "slack_connections",
        "sealed_token",
        SlackUserToken,
        &["workspace_id", "team_id"],
    ),
    column(
        "jumpcloud_connections",
        "sealed_api_key",
        JumpcloudApiKey,
        &["workspace_id", "org_id"],
    ),
    column(
        "render_connections",
        "sealed_token",
        RenderToken,
        &["workspace_id", "target_id", "'workspace'"],
    ),
    column(
        "render_connections",
        "sealed_org_audit_token",
        RenderToken,
        &["workspace_id", "org_id", "'org_audit'"],
    ),
    column(
        "digitalocean_connections",
        "sealed_token",
        DigitaloceanToken,
        &["workspace_id", "target_id"],
    ),
    column(
        "mongodb_atlas_connections",
        "sealed_client_secret",
        MongodbAtlasSecret,
        &["workspace_id", "target_id"],
    ),
    column(
        "azure_devops_connections",
        "sealed_secret",
        AzureDevopsCredential,
        &["workspace_id", "organization"],
    ),
    column(
        "bitbucket_connections",
        "sealed_token",
        BitbucketToken,
        &["workspace_id", "bb_workspace"],
    ),
    column(
        "gitlab_connections",
        "sealed_token",
        GitlabToken,
        &["workspace_id", "base_url"],
    ),
    column(
        "workspace_smtp_config",
        "sealed_password",
        NotificationSmtpPassword,
        &["workspace_id", "'smtp'"],
    ),
    column(
        "notification_destinations",
        "sealed_url",
        NotificationDestinationUrl,
        &["workspace_id", "'dest'", "id::text"],
    ),
    column(
        "notification_destinations",
        "sealed_signing_secret",
        NotificationWebhookSecret,
        &["workspace_id", "'whsec'", "id::text"],
    ),
    column(
        "workspace_slack_messages",
        "sealed_token",
        NotificationSlackToken,
        &["workspace_id", "'slack-messages'"],
    ),
    column(
        "ai_drafting_settings",
        "sealed_key",
        ConnectorSetting,
        &["'ai-drafting/v1'", "workspace_id", "base_url"],
    ),
    column(
        "task_sync_settings",
        "sealed_token",
        ConnectorSetting,
        &["'task-sync/v1'", "workspace_id", "provider", "'token'"],
    ),
    column(
        "task_sync_settings",
        "sealed_secret",
        ConnectorSetting,
        &["'task-sync/v1'", "workspace_id", "provider", "'secret'"],
    ),
    column(
        "connector_settings",
        "sealed_value",
        ConnectorSetting,
        &["provider", "setting"],
    ),
    column(
        "ticket_connections",
        "sealed_token",
        ConnectorSetting,
        &[
            "'ticket-connection/v1'",
            "workspace_id",
            "provider",
            "account_id",
        ],
    ),
    column(
        "member_passwords",
        "totp_secret",
        MemberTotpSecret,
        &["workspace_id", "member_id"],
    ),
    column(
        "workspace_sign_in_providers",
        "client_secret",
        SignInProviderSecret,
        &["workspace_id", "kind", "issuer"],
    ),
];

impl Column {
    /// The column that says whether a value is sealed, for the values a server without an
    /// encryption secret keeps too.
    pub fn sealed_flag(&self) -> Option<&'static str> {
        match self.purpose {
            MemberTotpSecret => Some("totp_sealed"),
            SignInProviderSecret => Some("secret_sealed"),
            _ => None,
        }
    }

    /// The SQL expression of the context a value is bound to.
    fn context(&self) -> String {
        let bound = |context: &[&str]| {
            context
                .iter()
                .map(|field| match *field {
                    "public_key" | "ml_dsa_public_key" => field.to_string(),
                    _ => format!("convert_to({field}, 'UTF8')"),
                })
                .collect::<Vec<_>>()
                .join(" || decode('00','hex') || ")
        };
        let mut aad = bound(self.context);
        if self.table == "connector_settings" {
            // A workspace's own setting is bound to that workspace too, as `saved_settings::aad` does.
            let version = format!("'{WORKSPACE_AAD}'");
            let own = [&[version.as_str(), "workspace_id"], self.context].concat();
            aad = format!(
                "CASE WHEN workspace_id IS NULL THEN {aad} ELSE {} END",
                bound(&own)
            );
        }
        aad
    }

    pub async fn read(
        &self,
        db: &mut PgConnection,
        include_retired: bool,
    ) -> Result<Vec<SealedRecord>, sqlx::Error> {
        let filter = match (self.sealed_flag(), self.purpose) {
            (Some(flag), _) => format!(" AND {flag}"),
            (None, HandoffSigningKey) if !include_retired => " AND retired_at IS NULL".to_owned(),
            _ => String::new(),
        };
        self.rows(db, &filter).await
    }

    /// The values kept before the server had an encryption secret, as they are.
    pub async fn read_unsealed(
        &self,
        db: &mut PgConnection,
    ) -> Result<Vec<SealedRecord>, sqlx::Error> {
        match self.sealed_flag() {
            Some(flag) => self.rows(db, &format!(" AND NOT {flag}")).await,
            None => Ok(Vec::new()),
        }
    }

    /// Puts `sealed` in the place of a value `read_unsealed` answered, and says how many rows
    /// changed: none when another server sealed it, or somebody saved a new value, in between.
    pub async fn replace_unsealed(
        &self,
        db: &mut PgConnection,
        row: &SealedRecord,
        sealed: Vec<u8>,
    ) -> Result<u64, sqlx::Error> {
        let Some(flag) = self.sealed_flag() else {
            return Ok(0);
        };
        let sql = format!(
            "UPDATE {table} SET {name} = $1, {flag} = true
             WHERE NOT {flag} AND {name} = $2 AND {aad} = $3",
            table = self.table,
            name = self.name,
            aad = self.context(),
        );
        let updated = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(sealed)
            .bind(&row.sealed)
            .bind(&row.aad)
            .execute(db)
            .await?;
        Ok(updated.rows_affected())
    }

    async fn rows(
        &self,
        db: &mut PgConnection,
        filter: &str,
    ) -> Result<Vec<SealedRecord>, sqlx::Error> {
        let sql = format!(
            "SELECT ctid::text, {aad}, {name} FROM {table} WHERE {name} IS NOT NULL{filter}",
            aad = self.context(),
            name = self.name,
            table = self.table
        );
        let rows: Vec<(String, Vec<u8>, Vec<u8>)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(db)
            .await?;
        Ok(rows
            .into_iter()
            .map(|(location, aad, sealed)| SealedRecord {
                location,
                purpose: self.purpose,
                aad,
                sealed,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_and_rotation_cover_every_purpose_once_per_column() {
        for purpose in Purpose::ALL {
            assert!(COLUMNS.iter().any(|column| column.purpose == purpose));
        }
        for (i, column) in COLUMNS.iter().enumerate() {
            assert!(
                !COLUMNS[..i]
                    .iter()
                    .any(|other| other.table == column.table && other.name == column.name)
            );
        }
    }
}
