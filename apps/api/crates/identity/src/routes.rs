//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::api_tokens::Scope;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{Members, Public, Token};
use open_compliance_core::route_guard::{self, ADMINISTER, ANY_MEMBER, ApiRoutes, OWN_CONTROLS};

use crate::{
    ai_assistant, api_tokens, assignment_members, first_setup, members, oidc_routes, workspace_name,
};

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/workspace/members",
            route_guard::get(Members(OWN_CONTROLS), assignment_members::list),
        )
        .route(
            "/workspace/name",
            route_guard::put(Members(ADMINISTER), workspace_name::rename)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/members",
            route_guard::get(Members(ADMINISTER), members::routes::list)
                .post(Members(ADMINISTER), members::routes::add)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/members/{member_id}/access-code",
            route_guard::post(Members(ADMINISTER), members::routes::reissue_code)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/members/{member_id}/role",
            route_guard::post(Members(ADMINISTER), members::routes::change_role)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/members/{member_id}/deactivate",
            route_guard::post(Members(ADMINISTER), members::routes::deactivate)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/api-tokens",
            route_guard::get(Members(ADMINISTER), api_tokens::list)
                .post(Members(ADMINISTER), api_tokens::create)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/api-tokens/{token_id}/revoke",
            route_guard::post(Members(ADMINISTER), api_tokens::revoke)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/ai-assistant",
            route_guard::get(Members(ANY_MEMBER), ai_assistant::read)
                .put(Members(ADMINISTER), ai_assistant::set)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/ai-assistant/tokens",
            route_guard::post(Members(ANY_MEMBER), ai_assistant::create_token)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/ai-assistant/tokens/{token_id}/revoke",
            route_guard::post(Members(ANY_MEMBER), ai_assistant::revoke_token)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/v1/mcp",
            route_guard::post(Token(Scope::AiAssistant), ai_assistant::mcp::serve)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K)),
        )
        .route(
            "/authentication",
            route_guard::get(
                Public("the sign-in page lists the sign-in methods before a session exists"),
                oidc_routes::options,
            ),
        )
        .route(
            "/setup",
            route_guard::get(
                Public("the sign-in page asks whether the deployment still needs its first administrator"),
                first_setup::read,
            )
            .post(
                Public("creates the first administrator before anyone can sign in, with the one-time code of the setup link the server printed"),
                first_setup::create,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/oidc/start",
            route_guard::post(
                Public("starts single sign-on before a session exists"),
                oidc_routes::start,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/oidc/callback",
            route_guard::get(
                Public("the identity provider returns the browser here to finish sign-in"),
                oidc_routes::callback,
            )
            .layer(axum::middleware::from_fn(oidc_routes::no_referrer)),
        )
}
