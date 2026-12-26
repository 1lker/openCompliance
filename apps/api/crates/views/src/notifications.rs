//! Email, Slack and webhook notifications about due, overdue and failed work: a daily digest per
//! member, an alert to operators when scheduled collection stays incomplete, and a test
//! message. Every message is recorded in the workspace's delivery log.

pub mod choices;
pub mod config;
pub mod destinations;
mod email_html;
pub mod email_settings;
mod fanout;
pub mod inbox;
pub mod mailer;
pub mod message;
mod notice_mail;
pub mod preferences;
pub mod routes;
pub mod slack_direct;
mod still_open;
mod store;
pub(crate) mod transport;
pub mod unsubscribe;
pub mod webhooks;
pub mod worker;
