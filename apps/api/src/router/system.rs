//! Router-package system, health, metrics, installation, and session routes.

use axum::extract::DefaultBodyLimit;

use crate::access::{self, AccessPolicy};
use crate::approval_example;
use crate::installation_identity;
use crate::limits;
use crate::ops_health;
use crate::ops_metrics;
use crate::route_guard::Requirement::{DirectMembers, Members, Public};
use crate::route_guard::{self, ADMINISTER, ANY_MEMBER, ApiRoutes};
use crate::setup_check;

pub(super) fn routes(access: &AccessPolicy) -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/v1/openapi.json",
            route_guard::get(
                Public("integrators need the static token contract before obtaining a token"),
                crate::openapi::v1::document,
            ),
        )
        .route(
            "/task-sync/{provider}",
            route_guard::post(
                Public("provider signatures authenticate task changes and Slack commands"),
                crate::task_sync::receive,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/task-sync-settings",
            route_guard::get(Members(ADMINISTER), crate::task_sync::settings::read),
        )
        .route(
            "/task-sync-settings/{provider}",
            route_guard::put(DirectMembers(ADMINISTER), crate::task_sync::settings::save)
                .delete(DirectMembers(ADMINISTER), crate::task_sync::settings::remove)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/health",
            route_guard::get(
                Public("probes readiness before anyone signs in"),
                ops_health::health,
            ),
        )
        .route(
            "/health/live",
            route_guard::get(
                Public("probes process liveness before anyone signs in"),
                ops_health::live,
            ),
        )
        .route(
            "/health/ready",
            route_guard::get(
                Public("probes readiness before anyone signs in"),
                ops_health::ready,
            ),
        )
        .route(
            "/metrics",
            route_guard::get(
                Public("opt-in Prometheus metrics; returns 404 unless enabled on the public listener with a token file"),
                ops_metrics::public_endpoint,
            ),
        )
        .route(
            "/installation/identity",
            route_guard::get(Members(ADMINISTER), installation_identity::get_identity)
                .post(DirectMembers(ADMINISTER), installation_identity::confirm_identity)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/workspace/setup-check",
            route_guard::get(Members(ADMINISTER), setup_check::read),
        )
        .route(
            "/session",
            route_guard::get(
                Public("answers whether the browser has a session, and why it ended"),
                access::current_session,
            )
            .post(Public("signs in with an access code"), access::sign_in)
            .delete(
                Public("signs out, also when the session has already ended"),
                access::sign_out,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/session/activity",
            route_guard::get(Members(ANY_MEMBER), access::session_lifetime)
                .post(Members(ANY_MEMBER), access::record_activity),
        )
        .merge(approval_example::switch::routes(access))
}
