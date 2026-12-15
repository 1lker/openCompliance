//! Router-package system, health, metrics, installation, and session routes.

use axum::extract::DefaultBodyLimit;

use crate::access::{self, AccessPolicy};
use crate::ai_drafting;
use crate::approval_example;
use crate::installation_identity;
use crate::limits;
use crate::ops_health;
use crate::ops_metrics;
use crate::route_guard::Requirement::{Members, Public};
use crate::route_guard::{self, ADMINISTER, ApiRoutes, MANAGE_PROGRAM};
use crate::setup_check;

pub(super) fn routes(access: &AccessPolicy) -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/ai-drafting/settings",
            route_guard::get(Members(ADMINISTER), ai_drafting::read)
                .put(Members(ADMINISTER), ai_drafting::save)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/ai-drafting/test",
            route_guard::post(Members(ADMINISTER), ai_drafting::test_connection)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/ai-drafting/policy",
            route_guard::post(Members(MANAGE_PROGRAM), ai_drafting::draft_policy)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/ai-drafting/answer",
            route_guard::post(Members(MANAGE_PROGRAM), ai_drafting::suggest_answer)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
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
                .post(Members(ADMINISTER), installation_identity::confirm_identity)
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
        .merge(approval_example::switch::routes(access))
}
