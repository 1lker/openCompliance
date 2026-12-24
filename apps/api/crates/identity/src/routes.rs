//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::api_tokens::Scope;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{DirectMembers, Members, Public, Token};
use open_compliance_core::route_guard::{
    self, ADMINISTER, ANY_INTERNAL_MEMBER, ANY_MEMBER, ApiRoutes, MANAGE_SIGN_IN, OWN_CONTROLS,
};

use crate::{
    ai_assistant, api_tokens, assignment_members, first_setup, language_settings, members, my_name,
    oidc_routes, saml, website_profile, workspace_brand, workspace_name,
};
use crate::{embedding, password_sign_in, scim, session_settings, workspace_period_settings};

pub fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/workspace/frame-origins",
            route_guard::get(Members(ADMINISTER), embedding::read_origins)
                .put(DirectMembers(ADMINISTER), embedding::save_origins)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/v1/embed-links",
            route_guard::post(Token(Scope::EmbedSignIn), embedding::issue)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/v1/embed-links/redeem",
            route_guard::post(Token(Scope::EmbedSignIn), embedding::redeem)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/embed/start",
            route_guard::get(
                Public("binds a browser challenge before sign-in"),
                embedding::start,
            ),
        )
        .route(
            "/embed/finish",
            route_guard::post(
                Public("exchanges the bound browser proof after backend redemption"),
                embedding::finish,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/workspace/saml",
            route_guard::get(Members(ADMINISTER), saml::read)
                .put(DirectMembers(MANAGE_SIGN_IN), saml::save)
                .delete(DirectMembers(MANAGE_SIGN_IN), saml::delete)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/workspace/saml/test",
            route_guard::post(DirectMembers(MANAGE_SIGN_IN), saml::test_connection),
        )
        .route(
            "/saml/start",
            route_guard::post(Public("starts SAML before a session exists"), saml::start)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/saml/{workspace}/metadata",
            route_guard::get(
                Public("published service provider metadata for identity providers"),
                saml::metadata,
            ),
        )
        .route(
            "/saml/{workspace}/acs",
            route_guard::post(
                Public("receives the signed identity assertion before sign-in"),
                saml::consume,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K))
            .layer(axum::middleware::from_fn(saml::throttle_acs))
            .layer(axum::middleware::from_fn(oidc_routes::no_referrer)),
        )
        .route(
            "/workspace/scim",
            route_guard::get(Members(ADMINISTER), scim::settings)
                .put(DirectMembers(ADMINISTER), scim::map_group)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route("/v1/scim/v2/{workspace}/Users",
            route_guard::get(Token(Scope::Scim), scim::list_users)
                .post(Token(Scope::Scim), scim::create_user)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route("/v1/scim/v2/{workspace}/Users/{id}",
            route_guard::get(Token(Scope::Scim), scim::read_user)
                .put(Token(Scope::Scim), scim::replace_user)
                .patch(Token(Scope::Scim), scim::patch_user)
                .delete(Token(Scope::Scim), scim::delete_user)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route("/v1/scim/v2/{workspace}/Groups",
            route_guard::get(Token(Scope::Scim), scim::list_groups)
                .post(Token(Scope::Scim), scim::create_group)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route("/v1/scim/v2/{workspace}/Groups/{id}",
            route_guard::get(Token(Scope::Scim), scim::read_group)
                .put(Token(Scope::Scim), scim::replace_group)
                .patch(Token(Scope::Scim), scim::patch_group)
                .delete(Token(Scope::Scim), scim::delete_group)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/workspace/roles",
            route_guard::get(Members(ADMINISTER), crate::roles::list)
                .post(DirectMembers(ADMINISTER), crate::roles::change)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/workspace/members",
            route_guard::get(Members(OWN_CONTROLS), assignment_members::list),
        )
        .route(
            "/language-settings",
            route_guard::get(Members(ANY_MEMBER), language_settings::read),
        )
        .route(
            "/workspace/session-settings",
            route_guard::get(Members(ADMINISTER), session_settings::show)
                .put(DirectMembers(ADMINISTER), session_settings::change)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/workspace/periods",
            route_guard::get(Members(ANY_INTERNAL_MEMBER), workspace_period_settings::show)
                .put(
                    DirectMembers(ADMINISTER),
                    workspace_period_settings::change,
                )
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/sign-in",
            route_guard::get(
                Public("the sign-in page asks whether to offer a password form"),
                password_sign_in::options,
            ),
        )
        .route(
            "/sign-in/password",
            route_guard::post(
                Public("the first step of a password sign-in, before any session exists"),
                password_sign_in::sign_in,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/sign-in/code",
            route_guard::post(
                Public("the second step of a password sign-in, which opens the session"),
                password_sign_in::finish,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/sign-in/reset",
            route_guard::post(
                Public("asks for a password reset link by email, before any session exists"),
                password_sign_in::reset::request,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/sign-in/reset/password",
            route_guard::post(
                Public("a reset link with the second step sets a new password and opens the session"),
                password_sign_in::reset::finish,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/sign-in/provider",
            route_guard::post(
                Public("the start of a sign-in at a connected provider, before any session exists"),
                password_sign_in::providers::start,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/sign-in/provider/callback",
            route_guard::get(
                Public("the provider sends the browser back here, before any session exists"),
                password_sign_in::providers::callback,
            )
            .layer(axum::middleware::from_fn(oidc_routes::no_referrer)),
        )
        .route(
            "/workspace/sign-in-providers",
            route_guard::get(Members(ADMINISTER), password_sign_in::providers::read)
                .put(DirectMembers(MANAGE_SIGN_IN), password_sign_in::providers::save)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/workspace/sign-in-providers/{kind}",
            route_guard::delete(DirectMembers(MANAGE_SIGN_IN), password_sign_in::providers::remove),
        )
        .route(
            "/sign-in/passkey",
            route_guard::post(
                Public("the start of a passkey sign-in, before any session exists"),
                password_sign_in::passkeys::sign_in,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/sign-in/passkey/finish",
            route_guard::post(
                Public("the device's answer to a passkey sign-in, which opens the session"),
                password_sign_in::passkeys::finish,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/account/sign-in",
            route_guard::get(Members(ANY_MEMBER), password_sign_in::show),
        )
        .route(
            "/account/passkeys",
            route_guard::post(DirectMembers(ANY_MEMBER), password_sign_in::passkeys::start)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/account/passkeys/confirm",
            route_guard::post(DirectMembers(ANY_MEMBER), password_sign_in::passkeys::confirm)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/account/passkeys/remove",
            route_guard::post(DirectMembers(ANY_MEMBER), password_sign_in::passkeys::remove)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/account/password",
            route_guard::post(DirectMembers(ANY_MEMBER), password_sign_in::start)
                .put(DirectMembers(ANY_MEMBER), password_sign_in::change)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/account/password/confirm",
            route_guard::post(DirectMembers(ANY_MEMBER), password_sign_in::confirm)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/account/password/remove",
            route_guard::post(DirectMembers(ANY_MEMBER), password_sign_in::remove)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/account/recovery-codes",
            route_guard::post(DirectMembers(ANY_MEMBER), password_sign_in::replace_codes)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/me/language",
            route_guard::put(Members(ANY_MEMBER), language_settings::set_mine)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/me/name",
            route_guard::put(Members(ANY_MEMBER), my_name::set_mine)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/workspace/language",
            route_guard::put(DirectMembers(ADMINISTER), language_settings::set_default)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/workspace/name",
            route_guard::put(DirectMembers(ADMINISTER), workspace_name::rename)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/workspace/brand",
            route_guard::get(Members(ANY_MEMBER), workspace_brand::read)
                .put(DirectMembers(ADMINISTER), workspace_brand::set_brand)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/workspace/areas",
            route_guard::put(DirectMembers(ADMINISTER), workspace_brand::set_areas)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/workspace/website",
            route_guard::put(DirectMembers(ADMINISTER), workspace_brand::set_website)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/workspace/website-profile",
            route_guard::post(DirectMembers(ADMINISTER), website_profile::read)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/workspace/favicon",
            route_guard::get(Members(ANY_MEMBER), workspace_brand::read_favicon),
        )
        .route(
            "/workspace/logo",
            route_guard::get(Members(ANY_MEMBER), workspace_brand::read_logo)
                .put(DirectMembers(ADMINISTER), workspace_brand::upload_logo)
                .delete(DirectMembers(ADMINISTER), workspace_brand::remove_logo)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/members",
            route_guard::get(Members(ADMINISTER), members::routes::list)
                .post(DirectMembers(ADMINISTER), members::routes::add)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/members/{member_id}/access-code",
            route_guard::post(DirectMembers(ADMINISTER), members::routes::reissue_code)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/members/{member_id}/role",
            route_guard::post(DirectMembers(ADMINISTER), members::routes::change_role)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/members/{member_id}/email",
            route_guard::post(DirectMembers(ADMINISTER), members::routes::change_email)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/members/{member_id}/deactivate",
            route_guard::post(DirectMembers(ADMINISTER), members::routes::deactivate)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/service-accounts/{account_id}/revoke",
            route_guard::post(DirectMembers(ADMINISTER), api_tokens::service::revoke_account)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/service-accounts/{account_id}/grants/revoke",
            route_guard::post(DirectMembers(ADMINISTER), api_tokens::service::revoke_grant)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/service-accounts/{account_id}/responsible",
            route_guard::post(DirectMembers(ADMINISTER), api_tokens::service::reassign)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/v1/service-account/tokens",
            route_guard::post(Token(Scope::RotateToken), api_tokens::service::rotate)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/api-tokens",
            route_guard::get(Members(ADMINISTER), api_tokens::list)
                .post(DirectMembers(ADMINISTER), api_tokens::create)
                // Room for a token that uploads to every control and evidence request of a large workspace.
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/api-tokens/{token_id}/revoke",
            route_guard::post(DirectMembers(ADMINISTER), api_tokens::revoke)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/ai-assistant",
            route_guard::get(Members(ANY_MEMBER), ai_assistant::read)
                .put(DirectMembers(ADMINISTER), ai_assistant::set)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/ai-assistant/tokens",
            route_guard::post(DirectMembers(ANY_MEMBER), ai_assistant::create_token)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/ai-assistant/tokens/{token_id}/revoke",
            route_guard::post(DirectMembers(ANY_MEMBER), ai_assistant::revoke_token)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/v1/mcp",
            route_guard::post(Token(Scope::AiAssistant), ai_assistant::mcp::serve)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_64K))
                .layer(axum::middleware::from_fn(ai_assistant::oauth::challenge)),
        )
        .route(
            "/oauth/protected-resource",
            route_guard::get(
                Public("an AI assistant reads where to sign in before it holds a token"),
                ai_assistant::oauth::protected_resource,
            ),
        )
        .route(
            "/oauth/authorization-server",
            route_guard::get(
                Public("an AI assistant reads how to sign in before it holds a token"),
                ai_assistant::oauth::authorization_server,
            ),
        )
        .route(
            "/oauth/register",
            route_guard::post(
                Public("an AI assistant registers itself before any member allows it"),
                ai_assistant::oauth::register,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/oauth/token",
            route_guard::post(
                Public("an AI assistant trades a code or a refresh token; each proves itself"),
                ai_assistant::oauth::token,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
        )
        .route(
            "/oauth/authorize",
            route_guard::get(Members(ANY_MEMBER), ai_assistant::oauth::read_authorization)
                .post(DirectMembers(ANY_MEMBER), ai_assistant::oauth::decide_authorization)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_8K)),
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

pub fn platform_routes() -> ApiRoutes {
    use crate::platform;
    use route_guard::Requirement::Platform;
    ApiRoutes::new()
        .route(
            "/platform/v1/workspaces",
            route_guard::get(Platform("list"), platform::list)
                .post(Platform("create"), platform::create)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/platform/v1/workspaces/{id}/budget",
            route_guard::put(Platform("budget"), platform::usage::set_budget)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/platform/v1/workspaces/{id}/suspend",
            route_guard::post(Platform("suspend"), platform::suspend),
        )
        .route(
            "/platform/v1/workspaces/{id}/resume",
            route_guard::post(Platform("resume"), platform::resume),
        )
        .route(
            "/platform/v1/workspaces/{id}",
            route_guard::delete(Platform("delete"), platform::delete),
        )
        .route(
            "/platform/v1/workspaces/{id}/service-accounts",
            route_guard::post(Platform("first_service"), platform::first_service),
        )
        .route(
            "/platform/v1/signup-requests",
            route_guard::get(Platform("pending"), platform::pending),
        )
        .route(
            "/platform/v1/signup-requests/{id}/approve",
            route_guard::post(Platform("approve"), platform::approve),
        )
        .route(
            "/platform/v1/signup-requests/{id}/reject",
            route_guard::post(Platform("reject"), platform::reject),
        )
}

pub fn signup_routes() -> ApiRoutes {
    use crate::platform::signup;
    ApiRoutes::new()
        .route(
            "/signup",
            route_guard::get(
                Public("Visitors need the signup policy before joining"),
                signup::policy,
            )
            .post(
                Public("Requests email verification before a membership exists"),
                signup::submit,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/signup/confirm",
            route_guard::post(
                Public("Proves control of a mailbox with a single-use challenge"),
                signup::confirm,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
}
