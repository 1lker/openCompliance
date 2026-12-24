//! Persist the right to retry, never a usable link. SMTP runs with no transaction open.
use std::time::Duration;

use open_compliance_core::{
    account_mail,
    email_page::{Email, Link, Page},
};

use super::{
    AppError, AppState, Mailer, PgConnection, PlatformInvitation, access, db, store, unavailable,
};

pub(super) struct Delivery {
    pub(super) invitation: PlatformInvitation,
    recipient: String,
    digest: [u8; 32],
}

impl Delivery {
    pub(super) async fn enqueue(
        conn: &mut PgConnection,
        invitation: PlatformInvitation,
        member: &str,
        recipient: String,
        digest: [u8; 32],
    ) -> Result<Self, AppError> {
        sqlx::query(
            "INSERT INTO platform_invitation_deliveries (workspace_id,member_id,email,digest)
                     VALUES ($1,$2,$3,$4)",
        )
        .bind(&invitation.id)
        .bind(member)
        .bind(&recipient)
        .bind(digest.as_slice())
        .execute(conn)
        .await
        .map_err(db)?;
        Ok(Self {
            invitation,
            recipient,
            digest,
        })
    }

    pub(super) async fn send(self, state: &AppState, mailer: &Mailer) -> Result<(), AppError> {
        let id = &self.invitation.id;
        // The administrator has not signed in yet, so the workspace's language is theirs.
        let (language, workspace): (String, Option<String>) =
            sqlx::query_as("SELECT default_language, display_name FROM workspaces WHERE id=$1")
                .bind(id)
                .fetch_one(&state.pool)
                .await
                .map_err(db)?;
        let words = account_mail::words(&language);
        let link = &self.invitation.invitation_link;
        let named = workspace.as_deref().unwrap_or(account_mail::PRODUCT);
        let email = Email {
            subject: words.workspace_subject.clone(),
            text: account_mail::fill(&words.workspace_body, &[("link", link), ("id", id)]),
            page: Page {
                heading: words.page.workspace_heading.clone(),
                paragraphs: vec![account_mail::fill(
                    &words.page.workspace_text,
                    &[("workspace", named)],
                )],
                button: Some(Link::new(&words.page.sign_in_button, link)),
                note: Some(account_mail::fill(
                    &words.page.workspace_note,
                    &[("id", id)],
                )),
                from: workspace,
                ..Page::default()
            },
            logo: None,
        };
        mailer
            .send(&self.recipient, account_mail::language(&language), email)
            .await
            .map_err(|_| unavailable())?;
        sqlx::query(
            "DELETE FROM platform_invitation_deliveries WHERE workspace_id=$1 AND digest=$2",
        )
        .bind(id)
        .bind(self.digest.as_slice())
        .execute(&state.pool)
        .await
        .map_err(db)?;
        Ok(())
    }
}

async fn retry(state: &AppState, workspace: &str) -> Result<Option<Delivery>, AppError> {
    let mut tx = state.pool.begin().await.map_err(db)?;
    // A copy still holds the invitations of the installation it was copied from.
    if open_compliance_core::installation_identity::is_paused_held(&mut tx)
        .await
        .map_err(db)?
    {
        return Ok(None);
    }
    access::require_current_sign_in(&mut tx, &state.access).await?;
    let Some((id, member, recipient, digest)) =
        sqlx::query_as::<_, (String, String, String, Vec<u8>)>(
            "SELECT d.workspace_id,d.member_id,d.email,d.digest
           FROM platform_invitation_deliveries d JOIN workspace_lifecycle l USING(workspace_id)
          WHERE d.retry_at<=statement_timestamp() AND d.expires_at>statement_timestamp()
            AND l.suspended_at IS NULL AND d.workspace_id=$1
          FOR UPDATE OF d SKIP LOCKED FOR SHARE OF l SKIP LOCKED",
        )
        .bind(workspace)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    access::lock_workspace(&mut tx, &id).await.map_err(db)?;
    store::locked_role(&mut tx, &id, &member).await?;
    // Do not replace a redeemed, revoked or independently reissued credential,
    // or send to a mailbox that is no longer the administrator's contact.
    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_member_profiles
         WHERE workspace_id=$1 AND member_id=$2 AND lower(btrim(contact_email))=lower(btrim($3)) AND deactivated_at IS NULL)
         AND (EXISTS (SELECT 1 FROM access_codes WHERE workspace_id=$1 AND member_id=$2
                      AND digest=$4 AND expires_at>statement_timestamp())
           OR EXISTS (SELECT 1 FROM identity_invitations WHERE workspace_id=$1 AND member_id=$2
                      AND digest=$4 AND expires_at>statement_timestamp()))",
    )
    .bind(&id)
    .bind(&member)
    .bind(&recipient)
    .bind(digest)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    if !live {
        sqlx::query("DELETE FROM platform_invitation_deliveries WHERE workspace_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        return Ok(None);
    }
    let issued = store::replace_unused_code(&mut tx, &id, &member, &member)
        .await?
        .ok_or_else(unavailable)?;
    let digest = access::digest_token(&issued.code).ok_or_else(unavailable)?;
    sqlx::query(
        "UPDATE platform_invitation_deliveries SET digest=$2,
                 retry_at=statement_timestamp()+interval '5 minutes' WHERE workspace_id=$1",
    )
    .bind(&id)
    .bind(digest.as_slice())
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Some(Delivery {
        recipient,
        digest,
        invitation: PlatformInvitation {
            id,
            invitation_link: format!("{}/#code={}", state.access.origin(), issued.code),
            expires_at: issued.expires_at,
        },
    }))
}

pub async fn deliver_due(state: &AppState, mailer: &Mailer) {
    if sqlx::query(
        "DELETE FROM platform_invitation_deliveries WHERE expires_at<=statement_timestamp()",
    )
    .execute(&state.pool)
    .await
    .is_err()
    {
        tracing::error!("Invitation retry cleanup failed");
    }
    // Visit each candidate at most once. Recheck eligibility under the row locks
    // in retry, since another worker can claim or finish a delivery in between.
    let due = sqlx::query_scalar::<_, String>(
        "SELECT d.workspace_id FROM platform_invitation_deliveries d
         JOIN workspace_lifecycle l USING (workspace_id)
         WHERE d.retry_at<=statement_timestamp() AND d.expires_at>statement_timestamp()
           AND l.suspended_at IS NULL ORDER BY d.retry_at,d.workspace_id LIMIT 16",
    )
    .fetch_all(&state.pool)
    .await;
    let Ok(workspaces) = due else {
        tracing::error!("Invitation retries could not be read");
        return;
    };
    for workspace in workspaces {
        match retry(state, &workspace).await {
            Ok(Some(delivery)) => {
                if delivery.send(state, mailer).await.is_err() {
                    tracing::warn!("Workspace invitation deferred");
                }
            }
            Ok(None) => {}
            Err(_) => {
                tracing::error!("Invitation retry failed");
                // The failed transaction rolled back its claim. Give later batches
                // room without overwriting a concurrent worker's new retry time.
                if sqlx::query(
                    "UPDATE platform_invitation_deliveries
                     SET retry_at=statement_timestamp()+interval '5 minutes'
                     WHERE workspace_id=$1 AND retry_at<=statement_timestamp()",
                )
                .bind(&workspace)
                .execute(&state.pool)
                .await
                .is_err()
                {
                    tracing::error!("Invitation retry could not be deferred");
                }
            }
        }
    }
}

pub async fn run(state: AppState, mailer: Mailer) {
    loop {
        deliver_due(&state, &mailer).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}
