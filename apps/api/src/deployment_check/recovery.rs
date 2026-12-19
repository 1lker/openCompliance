use open_compliance_core::server_secret::{self, Purpose};
use sqlx::Connection;

use super::{DATABASE_CHECK_TIMEOUT, Database, connect, inspect_ledger, ledger_error};
use crate::{
    configured_evidence_store,
    installation_identity::{
        RecoveryDatabaseState, RecoveryEncryptionSecret, RecoveryPrivateEvidence,
        RecoveryTransientSignIn, RecoveryVerificationReport,
    },
};

pub(crate) type Report = RecoveryVerificationReport;

struct SealedRecord {
    purpose: Purpose,
    aad: Vec<u8>,
    sealed: Vec<u8>,
}

struct RecoverySnapshot {
    has_sign_in: bool,
    evidence_references: Vec<String>,
    sealed_records: Vec<SealedRecord>,
}

fn purpose_tag(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::DocumentSealKey => "document_seal_key",
        Purpose::HandoffSigningKey => "handoff_signing_key",
        Purpose::GoogleRefreshToken => "google_refresh_token",
        Purpose::SlackUserToken => "slack_user_token",
        Purpose::JumpcloudApiKey => "jumpcloud_api_key",
        Purpose::HerokuToken => "heroku_token",
        Purpose::RenderToken => "render_token",
        Purpose::DigitaloceanToken => "digitalocean_token",
        Purpose::MongodbAtlasSecret => "mongodb_atlas_secret",
        Purpose::AzureDevopsCredential => "azure_devops_credential",
        Purpose::BitbucketToken => "bitbucket_token",
        Purpose::GitlabToken => "gitlab_token",
        Purpose::NotificationSmtpPassword => "notification_smtp_password",
        Purpose::NotificationDestinationUrl => "notification_destination_url",
        Purpose::NotificationWebhookSecret => "notification_webhook_secret",
        Purpose::ConnectorSetting => "connector_setting",
        Purpose::MemberTotpSecret => "member_totp_secret",
    }
}

fn parse_purpose_tag(tag: &str) -> Option<Purpose> {
    const ALL: &[Purpose] = &[
        Purpose::DocumentSealKey,
        Purpose::HandoffSigningKey,
        Purpose::GoogleRefreshToken,
        Purpose::SlackUserToken,
        Purpose::JumpcloudApiKey,
        Purpose::HerokuToken,
        Purpose::RenderToken,
        Purpose::DigitaloceanToken,
        Purpose::MongodbAtlasSecret,
        Purpose::AzureDevopsCredential,
        Purpose::BitbucketToken,
        Purpose::GitlabToken,
        Purpose::NotificationSmtpPassword,
        Purpose::NotificationDestinationUrl,
        Purpose::NotificationWebhookSecret,
        Purpose::ConnectorSetting,
        Purpose::MemberTotpSecret,
    ];
    ALL.iter()
        .copied()
        .find(|purpose| purpose_tag(*purpose) == tag)
}

fn map_database(database: Database) -> RecoveryDatabaseState {
    match database {
        Database::Unavailable => RecoveryDatabaseState::Unavailable,
        Database::Empty => RecoveryDatabaseState::Empty,
        Database::Pending => RecoveryDatabaseState::Pending,
        Database::Incompatible => RecoveryDatabaseState::Incompatible,
        Database::Current => RecoveryDatabaseState::Current,
    }
}

pub(crate) async fn inspect() -> Report {
    let (database, snapshot) = tokio::time::timeout(DATABASE_CHECK_TIMEOUT, read_snapshot())
        .await
        .unwrap_or((Database::Unavailable, None));
    let Some(snapshot) = snapshot else {
        return Report {
            database: map_database(database),
            transient_sign_in: RecoveryTransientSignIn::NotChecked,
            private_evidence: RecoveryPrivateEvidence::NotChecked,
            encryption_secret: Some(RecoveryEncryptionSecret::NotChecked),
        };
    };
    Report {
        database: map_database(database),
        transient_sign_in: if snapshot.has_sign_in {
            RecoveryTransientSignIn::Present
        } else {
            RecoveryTransientSignIn::Absent
        },
        private_evidence: verify_private_evidence(&snapshot.evidence_references).await,
        encryption_secret: Some(verify_encryption_secret(&snapshot.sealed_records)),
    }
}

async fn read_snapshot() -> (Database, Option<RecoverySnapshot>) {
    let unavailable = (Database::Unavailable, None);
    let Some(mut connection) = connect().await else {
        return unavailable;
    };
    let Ok(mut tx) = connection
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
    else {
        return unavailable;
    };

    let inspected = async {
        let database = inspect_ledger(&mut tx).await?;
        if !matches!(database, Database::Current) {
            return Ok((database, None));
        }
        let (has_sign_in, evidence_references): (bool, Vec<String>) = sqlx::query_as(
            "SELECT EXISTS (SELECT FROM sessions)
                 OR EXISTS (SELECT FROM access_codes)
                 OR EXISTS (SELECT FROM oidc_login_attempts)
                 OR EXISTS (SELECT FROM identity_invitations)
                 OR EXISTS (SELECT FROM first_setup_token)
                 OR EXISTS (SELECT FROM sign_in_challenges)
                 OR EXISTS (SELECT FROM passkey_registrations)
                 OR EXISTS (SELECT FROM passkey_sign_ins)
                 OR EXISTS (SELECT FROM password_resets),
                 ARRAY(SELECT DISTINCT digest FROM live_evidence_objects)",
        )
        .fetch_one(&mut *tx)
        .await?;

        let raw_sealed: Vec<(String, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT 'document_seal_key',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || public_key,
                    sealed_private_key
               FROM document_seal_keys
              UNION ALL
             SELECT 'handoff_signing_key',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || public_key,
                    sealed_private_key
               FROM handoff_signing_keys
              WHERE retired_at IS NULL
             UNION ALL
             SELECT 'handoff_signing_key',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || ml_dsa_public_key,
                    ml_dsa_sealed_private_key
               FROM handoff_signing_keys
              WHERE retired_at IS NULL AND ml_dsa_public_key IS NOT NULL
             UNION ALL
             SELECT 'google_refresh_token',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(connection_id, 'UTF8'),
                    sealed_refresh_token
               FROM google_workspace_grants
             UNION ALL
             SELECT 'slack_user_token',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(team_id, 'UTF8'),
                    sealed_token
               FROM slack_connections
             UNION ALL
             SELECT 'jumpcloud_api_key',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(org_id, 'UTF8'),
                    sealed_api_key
               FROM jumpcloud_connections
             UNION ALL
             SELECT 'heroku_token',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(target_id, 'UTF8'),
                    sealed_token
               FROM heroku_connections
             UNION ALL
             SELECT 'render_token',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(target_id, 'UTF8')
                        || E'\\\\x00'::bytea || convert_to('workspace', 'UTF8'),
                    sealed_token
               FROM render_connections
             UNION ALL
             SELECT 'render_token',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(org_id, 'UTF8')
                        || E'\\\\x00'::bytea || convert_to('org_audit', 'UTF8'),
                    sealed_org_audit_token
               FROM render_connections
              WHERE org_id IS NOT NULL AND sealed_org_audit_token IS NOT NULL
             UNION ALL
             SELECT 'digitalocean_token',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(target_id, 'UTF8'),
                    sealed_token
               FROM digitalocean_connections
             UNION ALL
             SELECT 'mongodb_atlas_secret',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(target_id, 'UTF8'),
                    sealed_client_secret
               FROM mongodb_atlas_connections
             UNION ALL
             SELECT 'azure_devops_credential',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(organization, 'UTF8'),
                    sealed_secret
               FROM azure_devops_connections
              WHERE sealed_secret IS NOT NULL
             UNION ALL
             SELECT 'bitbucket_token',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(bb_workspace, 'UTF8'),
                    sealed_token
               FROM bitbucket_connections
              WHERE sealed_token IS NOT NULL
             UNION ALL
             SELECT 'gitlab_token',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(base_url, 'UTF8'),
                    sealed_token
               FROM gitlab_connections
              WHERE sealed_token IS NOT NULL
             UNION ALL
             SELECT 'notification_smtp_password',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to('smtp', 'UTF8'),
                    sealed_password
               FROM workspace_smtp_config
              WHERE sealed_password IS NOT NULL
             UNION ALL
             SELECT 'notification_destination_url',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to('dest', 'UTF8')
                        || E'\\\\x00'::bytea || convert_to(id::text, 'UTF8'),
                    sealed_url
               FROM notification_destinations
             UNION ALL
             SELECT 'notification_webhook_secret',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to('whsec', 'UTF8')
                        || E'\\\\x00'::bytea || convert_to(id::text, 'UTF8'),
                    sealed_signing_secret
               FROM notification_destinations
              WHERE sealed_signing_secret IS NOT NULL
             UNION ALL
             SELECT 'connector_setting',
                    convert_to('ai-drafting/v1', 'UTF8') || E'\\\\x00'::bytea || convert_to(workspace_id, 'UTF8')
                        || E'\\\\x00'::bytea || convert_to(base_url, 'UTF8'),
                    sealed_key
               FROM ai_drafting_settings WHERE sealed_key IS NOT NULL
             UNION ALL
             SELECT 'connector_setting',
                    convert_to('task-sync/v1', 'UTF8') || E'\\\\x00'::bytea || convert_to(workspace_id, 'UTF8')
                        || E'\\\\x00'::bytea || convert_to(provider, 'UTF8')
                        || E'\\\\x00'::bytea || convert_to(field, 'UTF8'),
                    sealed
               FROM task_sync_settings
              CROSS JOIN LATERAL (VALUES ('token', sealed_token), ('secret', sealed_secret)) AS each(field, sealed)
              WHERE sealed IS NOT NULL
             UNION ALL
             SELECT 'connector_setting',
                    convert_to(provider, 'UTF8') || E'\\\\x00'::bytea || convert_to(setting, 'UTF8'),
                    sealed_value
               FROM connector_settings
              WHERE sealed_value IS NOT NULL
             UNION ALL
             SELECT 'member_totp_secret',
                    convert_to(workspace_id, 'UTF8') || E'\\\\x00'::bytea || convert_to(member_id, 'UTF8'),
                    totp_secret
               FROM member_passwords
              WHERE totp_sealed",
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut sealed_records = Vec::with_capacity(raw_sealed.len());
        for (tag, aad, sealed) in raw_sealed {
            let Some(purpose) = parse_purpose_tag(&tag) else {
                return Err(sqlx::Error::Decode(
                    format!("unexpected sealed record tag: {tag}").into(),
                ));
            };
            sealed_records.push(SealedRecord {
                purpose,
                aad,
                sealed,
            });
        }

        Ok((
            database,
            Some(RecoverySnapshot {
                has_sign_in,
                evidence_references,
                sealed_records,
            }),
        ))
    }
    .await;
    if tx.rollback().await.is_err() {
        return unavailable;
    }
    inspected.unwrap_or_else(|error| (ledger_error(error), None))
}

async fn verify_private_evidence(references: &[String]) -> RecoveryPrivateEvidence {
    match configured_evidence_store() {
        Err(_) => RecoveryPrivateEvidence::InvalidStore,
        Ok(_) if references.is_empty() => RecoveryPrivateEvidence::NotReferenced,
        Ok(None) => RecoveryPrivateEvidence::StoreRequired,
        Ok(Some(store)) => {
            for digest in references {
                if store.read(digest).await.is_err() {
                    return RecoveryPrivateEvidence::Unverified;
                }
            }
            RecoveryPrivateEvidence::Verified
        }
    }
}

fn verify_encryption_secret(records: &[SealedRecord]) -> RecoveryEncryptionSecret {
    match server_secret::configure() {
        Err(_) => RecoveryEncryptionSecret::InvalidSecret,
        Ok(_) if records.is_empty() => RecoveryEncryptionSecret::NotReferenced,
        Ok(None) => RecoveryEncryptionSecret::SecretRequired,
        Ok(Some(secret)) => {
            if records
                .iter()
                .all(|record| secret.can_open(record.purpose, &record.aad, &record.sealed))
            {
                RecoveryEncryptionSecret::Verified
            } else {
                RecoveryEncryptionSecret::Unverified
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purpose_tags_roundtrip_for_notification_purposes_and_reject_unknown_tags() {
        for (purpose, expected_tag) in [
            (
                Purpose::NotificationSmtpPassword,
                "notification_smtp_password",
            ),
            (
                Purpose::NotificationDestinationUrl,
                "notification_destination_url",
            ),
            (
                Purpose::NotificationWebhookSecret,
                "notification_webhook_secret",
            ),
        ] {
            assert_eq!(purpose_tag(purpose), expected_tag);
            assert_eq!(parse_purpose_tag(expected_tag), Some(purpose));
        }
        assert_eq!(parse_purpose_tag("notification_unsubscribe_key"), None);
        assert_eq!(parse_purpose_tag("unknown_tag"), None);
    }
}
