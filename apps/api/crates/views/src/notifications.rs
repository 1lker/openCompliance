//! Email and webhook notifications about due, overdue and failed work: a daily digest per
//! member, an alert to operators when scheduled collection stays incomplete, and a test
//! message. Every message is recorded in the workspace's delivery log.

pub mod config;
pub mod message;
pub mod routes;
mod store;
mod transport;
pub mod worker;
