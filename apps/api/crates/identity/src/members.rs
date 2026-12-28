//! Workspace membership administration: adding people, changing roles, reissuing
//! sign-in codes and ending access. The CLI access commands use the same store functions.

pub mod codes;
pub(crate) mod email_changed;
pub mod example_roster;
pub mod replay;
pub mod routes;
pub mod store;
pub mod types;
