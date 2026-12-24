//! Emailing an invitation or sign-in link to the member it belongs to.
//!
//! The server keeps only the digest of a one-time code, so the person who was just shown the link
//! sends the code back. The server sends the link only to the contact email of the member whose
//! live code it is, in the sender's workspace, and stores nothing: the code never enters the
//! notification outbox or its delivery log. Without server email the person copies the link instead.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use open_compliance_core::{
    account_mail,
    email_page::{Drawing, Email, Link, Page},
    mail_language_sql,
    workspace_logo::PrintLogo,
};

use crate::{
    ApiError, AppError, AppState, ErrorCode, access, errors,
    notifications::{config::Config, transport},
};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InvitationEmailState {
    /// The server can email invitation and sign-in links.
    available: bool,
}

fn email_configured(config: Option<&Extension<Arc<Config>>>) -> bool {
    config.is_some_and(|Extension(config)| config.smtp.is_some())
}

#[utoipa::path(
    get, path = "/api/invitations/email", operation_id = "readInvitationEmail",
    responses(
        (status = 200, description = "Whether the server can email invitation and sign-in links", body = InvitationEmailState),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only members who invite people may ask", body = ApiError),
        (status = 500, description = "Could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
) -> Result<Json<InvitationEmailState>, AppError> {
    let (tx, _member) = access::guard(&state, &headers).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(InvitationEmailState {
        available: email_configured(config.as_ref()),
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendInvitationEmail {
    /// The one-time code of the invitation or sign-in link just issued.
    #[schema(min_length = 64, max_length = 64, pattern = "^[0-9a-f]{64}$")]
    code: String,
}

#[derive(sqlx::FromRow)]
struct Recipient {
    contact_email: Option<String>,
    display_name: Option<String>,
    expires_at: DateTime<Utc>,
    signed_in_before: bool,
    /// Whether the member belongs to the workspace's own team.
    internal: bool,
    workspace_name: Option<String>,
    sender_name: Option<String>,
    language: String,
}

#[utoipa::path(
    post, path = "/api/invitations/email", operation_id = "sendInvitationEmail",
    request_body = SendInvitationEmail,
    responses(
        (status = 204, description = "The link was handed to the mail server for the member's contact email. Nothing is stored."),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only members who invite people may send links, or the request origin was refused", body = ApiError),
        (status = 404, description = "The code is not a live, unused code of a member of this workspace", body = ApiError),
        (status = 409, description = "The server has no email configured (`notifications_not_configured`), or the member has no contact email (`member_email_missing`)", body = ApiError),
        (status = 502, description = "The mail server did not accept the message (`invitation_email_failed`)", body = ApiError),
        (status = 500, description = "The member could not be read", body = ApiError)
    )
)]
pub async fn send(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    payload: Result<Json<SendInvitationEmail>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let digest = access::digest_token(&input.code).ok_or_else(errors::not_found)?;
    let Some(Extension(config)) = config.filter(|config| email_configured(Some(config))) else {
        return Err(errors::conflict(ErrorCode::NotificationsNotConfigured));
    };
    let recipient: Option<Recipient> = sqlx::query_as(concat!(
        "WITH code AS (
             SELECT member_id, expires_at FROM access_codes
              WHERE digest = $1 AND workspace_id = $2 AND expires_at > statement_timestamp()
             UNION ALL
             SELECT member_id, expires_at FROM identity_invitations
              WHERE digest = $1 AND workspace_id = $2 AND expires_at > statement_timestamp()
         )
         SELECT p.contact_email, p.display_name, code.expires_at,
                m.first_signed_in_at IS NOT NULL AS signed_in_before,
                m.role = 'operator' AS internal,
                w.display_name AS workspace_name,
                (SELECT s.display_name FROM workspace_member_profiles s
                  WHERE s.workspace_id = $2 AND s.member_id = $3) AS sender_name,
                ",
        mail_language_sql!(),
        " AS language
           FROM code
           JOIN workspace_members m ON m.workspace_id = $2 AND m.member_id = code.member_id
           LEFT JOIN workspace_member_profiles p
                  ON p.workspace_id = $2 AND p.member_id = code.member_id
           JOIN workspaces w ON w.id = $2
          WHERE p.deactivated_at IS NULL"
    ))
    .bind(digest.as_slice())
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let logo = open_compliance_core::workspace_logo::load(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    // Nothing is written; the transaction ends before the mail server is reached.
    tx.commit().await.map_err(errors::database_unavailable)?;
    let recipient = recipient.ok_or_else(errors::not_found)?;
    let logo = match logo {
        Some(stored) => stored.print().await,
        None => None,
    };
    let to = recipient
        .contact_email
        .clone()
        .ok_or_else(|| errors::conflict(ErrorCode::MemberEmailMissing))?;
    let link = format!(
        "{}/#code={}",
        state.access.origin().trim_end_matches('/'),
        input.code
    );
    let email = message(&recipient, &link, logo);
    let smtp = config.smtp.as_ref().expect("email is configured");
    match transport::send_email(
        smtp,
        &to,
        account_mail::language(&recipient.language),
        email,
        None,
    )
    .await
    .result
    {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(transport::Failure::NoContactAddress) => {
            Err(errors::conflict(ErrorCode::MemberEmailMissing))
        }
        Err(failure) => {
            tracing::warn!(
                failure = failure.as_str(),
                "an invitation email was not sent"
            );
            Err(AppError::bad_gateway(ErrorCode::InvitationEmailFailed))
        }
    }
}

/// The email; the link is its only way in.
fn message(recipient: &Recipient, link: &str, logo: Option<PrintLogo>) -> Email {
    let words = account_mail::words(&recipient.language);
    let sender = recipient.sender_name.as_deref().unwrap_or(&words.someone);
    let place = words.place(recipient.workspace_name.as_deref());
    let workspace = recipient
        .workspace_name
        .as_deref()
        .unwrap_or(account_mail::PRODUCT);
    let expires = words.moment(recipient.expires_at);
    let (subject, body) = if recipient.signed_in_before {
        (&words.sign_in_subject, &words.sign_in_body)
    } else {
        (&words.invitation_subject, &words.invitation_body)
    };
    let values = [
        ("sender", sender),
        ("place", &place),
        ("workspace", workspace),
        ("expires", &expires),
        ("link", link),
    ];
    Email {
        subject: account_mail::fill(subject, &values),
        text: words.greeting(recipient.display_name.as_deref())
            + &account_mail::fill(body, &values),
        page: page(recipient, &values, link),
        logo,
    }
}

fn page(recipient: &Recipient, values: &[(&str, &str)], link: &str) -> Page {
    let words = &account_mail::words(&recipient.language).page;
    let fill = |template: &str| account_mail::fill(template, values);
    // The reason names the sender inside the sentence.
    let sender = recipient.sender_name.as_deref().unwrap_or(&words.someone);
    let why = |template: &str| Some(account_mail::fill(template, &[("sender", sender)]));
    let shared = Page {
        from: recipient.workspace_name.clone(),
        ..Page::default()
    };
    if recipient.signed_in_before {
        return Page {
            drawing: Drawing::Key,
            heading: words.sign_in_heading.clone(),
            paragraphs: vec![fill(&words.sign_in_text)],
            button: Some(Link::new(&words.sign_in_button, link)),
            note: Some(fill(&words.sign_in_note)),
            why: why(&words.sign_in_why),
            ..shared
        };
    }
    // An auditor or a tester is invited too, but not to the team.
    let (heading, text) = if recipient.internal && recipient.workspace_name.is_some() {
        (&words.invitation_heading, &words.invitation_text)
    } else {
        (
            &words.invitation_heading_outside,
            &words.invitation_text_outside,
        )
    };
    Page {
        drawing: Drawing::Envelope,
        heading: fill(heading),
        paragraphs: vec![fill(text)],
        button: Some(Link::new(&words.invitation_button, link)),
        note: Some(fill(&words.invitation_note)),
        why: why(&words.invitation_why),
        ..shared
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn recipient(signed_in_before: bool) -> Recipient {
        Recipient {
            contact_email: Some("ana@example.com".into()),
            display_name: Some("Ana".into()),
            expires_at: Utc.with_ymd_and_hms(2026, 12, 21, 9, 30, 0).unwrap(),
            signed_in_before,
            internal: true,
            workspace_name: Some("Acme".into()),
            sender_name: Some("Ada Admin".into()),
            language: "en".into(),
        }
    }

    #[test]
    fn a_member_who_signed_in_before_gets_a_sign_in_link() {
        let email = message(&recipient(true), "https://oc.example/#code=abc", None);
        assert_eq!(
            email.subject,
            "Your sign-in link for Acme on Open Compliance"
        );
        // The link is the member's only way in, so no language may lose it.
        for language in [
            "en", "tr", "de", "fr", "es", "it", "pt-BR", "nl", "ja", "xx",
        ] {
            for signed_in_before in [true, false] {
                let mut recipient = recipient(signed_in_before);
                recipient.language = language.into();
                let email = message(&recipient, "https://oc.example/#code=abc", None);
                assert_eq!(
                    email.page.button.unwrap().url,
                    "https://oc.example/#code=abc"
                );
                assert!(
                    email.text.contains("\n\nhttps://oc.example/#code=abc\n"),
                    "{language}"
                );
            }
        }
    }
}
