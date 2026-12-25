//! The email that tells a member their account has another address, sent to the old address and to
//! the new one. Each says so about itself and neither names the other: one of them may be read by
//! somebody else.

use open_compliance_core::{
    account_mail::{self, AccountMail},
    email_page::{Email, Page},
    mail_language_sql,
    outbound_mail::Mailer,
    workspace_logo::{self, PrintLogo, StoredLogo},
};
use sqlx::PgConnection;

#[derive(sqlx::FromRow)]
struct Recipient {
    contact_email: String,
    display_name: Option<String>,
    workspace_name: Option<String>,
    language: String,
}

/// What the emails need, read in the transaction that changed the address.
pub(crate) struct EmailChanged {
    previous: String,
    recipient: Recipient,
    logo: Option<StoredLogo>,
}

impl EmailChanged {
    pub(crate) async fn read(
        connection: &mut PgConnection,
        workspace: &str,
        member: &str,
        previous: String,
    ) -> Result<Self, sqlx::Error> {
        let recipient = sqlx::query_as(concat!(
            "SELECT btrim(p.contact_email) AS contact_email, p.display_name,
                    w.display_name AS workspace_name,
                    ",
            mail_language_sql!(),
            " AS language
             FROM workspace_members m
             JOIN workspace_member_profiles p USING (workspace_id, member_id)
             JOIN workspaces w ON w.id = m.workspace_id
             WHERE m.workspace_id = $1 AND m.member_id = $2"
        ))
        .bind(workspace)
        .bind(member)
        .fetch_one(&mut *connection)
        .await?;
        Ok(Self {
            previous,
            recipient,
            logo: workspace_logo::load(connection, workspace).await?,
        })
    }

    /// Hands both emails to the mail server. One that fails does not keep the other back, and
    /// neither is tried again.
    pub(crate) async fn send(self, mailer: &Mailer) {
        let words = account_mail::words(&self.recipient.language);
        let logo = match self.logo {
            Some(stored) => stored.print().await,
            None => None,
        };
        for (to, text) in [
            (&self.previous, &words.email_changed_old_body),
            (&self.recipient.contact_email, &words.email_changed_new_body),
        ] {
            let email = message(words, &self.recipient, text, logo.clone());
            let language = account_mail::language(&self.recipient.language);
            if let Err(failure) = mailer.send(to, language, email).await {
                tracing::warn!(?failure, "an email about a changed address was not sent");
            }
        }
    }
}

fn message(
    words: &AccountMail,
    recipient: &Recipient,
    text: &str,
    logo: Option<PrintLogo>,
) -> Email {
    let place = words.place(recipient.workspace_name.as_deref());
    let values = [("place", &*place)];
    let text = account_mail::fill(text, &values);
    Email {
        subject: account_mail::fill(&words.email_changed_subject, &values),
        page: Page {
            heading: words.page.email_changed_heading.clone(),
            paragraphs: text.trim().split("\n\n").map(str::to_owned).collect(),
            why: Some(words.page.email_changed_why.clone()),
            from: recipient.workspace_name.clone(),
            ..Page::default()
        },
        text: words.greeting(recipient.display_name.as_deref()) + &text,
        logo,
    }
}
