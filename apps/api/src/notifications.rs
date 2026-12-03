//! Email and webhook notifications about due, overdue and failed work: a daily digest per
//! member, an alert to operators when scheduled collection stays incomplete, and a test
//! message. Every message is recorded in the workspace's delivery log.

pub(crate) mod config;
mod message;
pub(crate) mod routes;
mod store;
mod transport;
pub(crate) mod worker;

#[cfg(test)]
mod tests;
