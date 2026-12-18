//! `open_compliance_github::github_schedule`, with the catch-up tests that hand the router a
//! GitHub connection.

pub(crate) use open_compliance_github::github_schedule::*;
#[cfg(test)]
use {
    crate::AppState, crate::access, crate::collection_catch_up::CatchUpSettings,
    crate::collection_catch_up::Step, crate::collection_catch_up::WindowCollector,
    crate::github_approval::Outcome, crate::github_routes::Connection,
    crate::github_schedule_store as schedules, crate::github_schedule_store::Scope,
    crate::github_window_store as windows, axum::Json, axum::http::StatusCode, chrono::DateTime,
    chrono::Utc, std::time::Duration,
};
#[cfg(test)]
mod catch_up_tests;
