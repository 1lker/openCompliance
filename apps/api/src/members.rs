//! Workspace membership administration: adding people, changing roles, reissuing
//! sign-in codes and ending access. The CLI access commands use the same store functions.

pub(crate) mod codes;
pub(crate) mod example_roster;
pub(crate) mod replay;
pub(crate) mod routes;
pub(crate) mod store;
pub(crate) mod types;

#[cfg(test)]
mod tests;
