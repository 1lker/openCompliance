//! Route registrations for this feature module.

use axum::extract::DefaultBodyLimit;
use open_compliance_core::limits;
use open_compliance_core::route_guard::Requirement::{
    DirectMembers, Members, MembersRecordingRefusals, Public,
};
use open_compliance_core::route_guard::{
    self, ApiRoutes, LEGAL_HOLD, MANAGE_PROGRAM, OWN_CONTROLS, PRIVACY, READ_RETENTION,
};

use crate::trust_center::access_requests;
use crate::{evidence_retention, platform_migration, trust_center};

pub(super) fn routes() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/retention/overview",
            route_guard::get(Members(READ_RETENTION), evidence_retention::overview),
        )
        .route(
            "/retention/rules/{evidence_class}",
            route_guard::put(Members(PRIVACY), evidence_retention::update_rule)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/retention/notices",
            route_guard::put(
                Members(PRIVACY),
                evidence_retention::kept_records::change_notices,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/retention/cookie-consents",
            route_guard::put(
                Members(PRIVACY),
                evidence_retention::kept_records::change_cookie_consents,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)),
        )
        .route(
            "/retention/preview",
            route_guard::get(Members(READ_RETENTION), evidence_retention::preview),
        )
        .route(
            "/retention/records/{evidence_class}/{record_id}/status",
            route_guard::get(Members(READ_RETENTION), evidence_retention::record_status),
        )
        .route(
            "/retention/run",
            route_guard::post(Members(PRIVACY), evidence_retention::run_manual)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/retention/tombstones",
            route_guard::get(Members(READ_RETENTION), evidence_retention::list_tombstones),
        )
        .route(
            "/retention/legal-holds",
            route_guard::get(Members(READ_RETENTION), evidence_retention::list_holds)
                .post(Members(LEGAL_HOLD), evidence_retention::place_hold)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/retention/legal-holds/{id}/release",
            route_guard::post(Members(LEGAL_HOLD), evidence_retention::release_hold)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_16K)),
        )
        .route(
            "/documents/{id}/versions/{version}/redactions",
            route_guard::get(
                Members(OWN_CONTROLS),
                evidence_retention::redactions::list_document_redactions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                evidence_retention::redactions::create_document_file_redaction,
            ),
        )
        .route(
            "/documents/{id}/versions/{version}/redactions/text",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                evidence_retention::redactions::create_document_text_redaction,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/documents/{id}/versions/{version}/redactions/{redaction_id}/download",
            route_guard::get(
                MembersRecordingRefusals(OWN_CONTROLS),
                evidence_retention::redactions::download_document_redaction,
            ),
        )
        .route(
            "/checks/{id}/revisions/{digest}/redactions",
            route_guard::get(
                Members(OWN_CONTROLS),
                evidence_retention::redactions::list_check_redactions,
            )
            .post(
                Members(MANAGE_PROGRAM),
                evidence_retention::redactions::create_check_redaction,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_256K)),
        )
        .route(
            "/checks/{id}/revisions/{digest}/redactions/{redaction_id}/download",
            route_guard::get(
                Members(OWN_CONTROLS),
                evidence_retention::redactions::download_check_redaction,
            ),
        )
        .route(
            "/migrations",
            route_guard::get(Members(MANAGE_PROGRAM), platform_migration::routes::list)
                .post(Members(MANAGE_PROGRAM), platform_migration::routes::run)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/migrations/uploads",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                platform_migration::routes::create_upload,
            ),
        )
        .route(
            "/migrations/uploads/{uploadId}/chunks",
            route_guard::put(
                Members(MANAGE_PROGRAM),
                platform_migration::routes::append_upload_chunk,
            )
            .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/migrations/uploads/{uploadId}",
            route_guard::delete(
                Members(MANAGE_PROGRAM),
                platform_migration::routes::delete_upload,
            ),
        )
        .route(
            "/migrations/preview",
            route_guard::post(Members(MANAGE_PROGRAM), platform_migration::routes::preview)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/migrations/{id}",
            route_guard::get(Members(MANAGE_PROGRAM), platform_migration::routes::detail),
        )
        .route(
            "/trust-center",
            route_guard::get(Members(MANAGE_PROGRAM), trust_center::overview),
        )
        .route(
            "/trust-center/updates",
            route_guard::get(Members(MANAGE_PROGRAM), trust_center::updates::list)
                .post(Members(MANAGE_PROGRAM), trust_center::updates::publish)
                .layer(DefaultBodyLimit::max(limits::BODY_LIMIT)),
        )
        .route(
            "/trust-center/settings",
            route_guard::put(DirectMembers(MANAGE_PROGRAM), trust_center::update_settings)
                .layer(DefaultBodyLimit::max(trust_center::SETTINGS_BODY_LIMIT)),
        )
        .route(
            "/trust-center/custom-domain/check",
            route_guard::post(
                Members(MANAGE_PROGRAM),
                trust_center::custom_domain::check_domain,
            )
            .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/trust-center/access-requests",
            route_guard::get(Members(MANAGE_PROGRAM), access_requests::list),
        )
        .route(
            "/trust-center/access-requests/decline-waiting",
            route_guard::post(Members(MANAGE_PROGRAM), access_requests::decline_waiting)
                .layer(DefaultBodyLimit::max(access_requests::REQUEST_BODY_LIMIT)),
        )
        .route(
            "/trust-center/access-requests/{id}/approve",
            route_guard::post(DirectMembers(MANAGE_PROGRAM), access_requests::approve)
                .layer(DefaultBodyLimit::max(access_requests::DECISION_BODY_LIMIT)),
        )
        .route(
            "/trust-center/access-requests/{id}/decline",
            route_guard::post(Members(MANAGE_PROGRAM), access_requests::decline)
                .layer(DefaultBodyLimit::max(access_requests::DECISION_BODY_LIMIT)),
        )
        .route(
            "/trust-center/access-requests/{id}/revoke",
            route_guard::post(Members(MANAGE_PROGRAM), access_requests::revoke)
                .layer(DefaultBodyLimit::max(access_requests::DECISION_BODY_LIMIT)),
        )
        .route(
            "/trust-center/access-requests/{id}/erase-requester",
            route_guard::post(
                DirectMembers(MANAGE_PROGRAM),
                access_requests::erase_requester,
            )
            .layer(DefaultBodyLimit::max(access_requests::DECISION_BODY_LIMIT)),
        )
        .route(
            "/trust-center/access-requests/{id}/nda-record",
            route_guard::get(Members(MANAGE_PROGRAM), access_requests::nda_record),
        )
        .route(
            "/trust-center/access-requests/{id}/link",
            route_guard::post(DirectMembers(MANAGE_PROGRAM), access_requests::reissue_link)
                .layer(DefaultBodyLimit::max(access_requests::DECISION_BODY_LIMIT)),
        )
        .route(
            "/trust-center/documents",
            route_guard::post(
                DirectMembers(MANAGE_PROGRAM),
                trust_center::publish_document,
            )
            .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/trust-center/documents/{id}",
            route_guard::put(DirectMembers(MANAGE_PROGRAM), trust_center::update_document)
                .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/trust-center/documents/{id}/withdraw",
            route_guard::post(
                DirectMembers(MANAGE_PROGRAM),
                trust_center::withdraw_document,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .route(
            "/trust-center/policies",
            route_guard::get(Members(MANAGE_PROGRAM), trust_center::policies::list),
        )
        .route(
            "/trust-center/policies/{policyId}",
            route_guard::put(
                DirectMembers(MANAGE_PROGRAM),
                trust_center::policies::publish,
            )
            .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/trust-center/policies/{policyId}/withdraw",
            route_guard::post(
                DirectMembers(MANAGE_PROGRAM),
                trust_center::policies::withdraw,
            )
            .layer(DefaultBodyLimit::max(limits::BODY_LIMIT_2K)),
        )
        .merge(public_trust_center())
}

/// The anonymous Trust Center routes: on the app, and the only API routes of the public Trust
/// Center site.
pub(crate) fn public_trust_center() -> ApiRoutes {
    ApiRoutes::new()
        .route(
            "/public/trust-center/{slug}",
            route_guard::get(
                Public(
                    "serves published Trust Center documents and, when enabled, the read-only subprocessor list to anonymous visitors",
                ),
                trust_center::public_view,
            ),
        )
        .route(
            "/public/trust-center/{slug}/entries",
            route_guard::get(
                Public("lists published document entries for an anonymous Trust Center embed"),
                trust_center::public_entries,
            ),
        )
        .route(
            "/public/trust-center/{slug}/favicon",
            route_guard::get(
                Public(
                    "serves the favicon an operator set for the public Trust Center page, or the icon made from the workspace's logo, only while that page is public",
                ),
                trust_center::public_favicon,
            ),
        )
        .route(
            "/public/trust-center/{slug}/share-image",
            route_guard::get(
                Public(
                    "serves the picture link previews show for the public Trust Center page, made from the workspace's logo, only while that page is public",
                ),
                trust_center::public_share_image,
            ),
        )
        .route(
            "/public/trust-center/{slug}/logo",
            route_guard::get(
                Public(
                    "serves the workspace's logo for the header of its public Trust Center page, only while that page is public",
                ),
                trust_center::public_logo,
            ),
        )
        .route(
            "/public/trust-center/{slug}/documents/{id}/download",
            route_guard::get(
                Public(
                    "serves a published Trust Center document attachment to anonymous visitors while published",
                ),
                trust_center::public_download,
            ),
        )
        .route(
            "/public/trust-center/{slug}/policies/{id}/download",
            route_guard::get(
                Public(
                    "serves the revision in force of a policy a member published on the Trust Center, as a PDF without the names of owner and approvers",
                ),
                trust_center::policies::public_download,
            ),
        )
        .route(
            "/public/trust-center/{slug}/subscriptions",
            route_guard::post(
                Public("Visitors can ask for a confirmation email without joining a workspace."),
                trust_center::subscriptions::subscribe,
            )
            .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/subscriptions/confirm",
            route_guard::post(
                Public("The single-use email token proves ownership of the address."),
                trust_center::subscriptions::confirm,
            )
            .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/subscriptions/unsubscribe",
            route_guard::post(
                Public("An emailed update token removes only its own subscription."),
                trust_center::subscriptions::unsubscribe,
            )
            .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/privacy-requests",
            route_guard::post(
                Public("Visitors can file a privacy request but cannot read the register."),
                trust_center::privacy::create,
            )
            .layer(DefaultBodyLimit::max(trust_center::BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/questionnaires",
            route_guard::post(
                Public("Visitors can submit questions to an opted-in public page without reading answers."),
                trust_center::questionnaires::create,
            )
            .layer(DefaultBodyLimit::max(trust_center::questionnaires::BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/access-requests",
            route_guard::post(
                Public(
                    "lets an anonymous visitor ask for documents published on request; it stores the request for an operator to decide and opens nothing",
                ),
                access_requests::create,
            )
            .layer(DefaultBodyLimit::max(access_requests::REQUEST_BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/access-requests/unconfirmed",
            route_guard::post(
                Public("The token from the email opens only the request it was sent for, so its visitor sees what they confirm."),
                access_requests::unconfirmed,
            )
            .layer(DefaultBodyLimit::max(access_requests::DECISION_BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/access-requests/confirm",
            route_guard::post(
                Public("The single-use email token proves the request came from its address."),
                access_requests::confirm,
            )
            .layer(DefaultBodyLimit::max(access_requests::DECISION_BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/access/{token}",
            route_guard::get(
                Public(
                    "the unguessable link token an operator issued on approval is the credential; it opens only that grant until it ends or is revoked",
                ),
                access_requests::public_grant,
            ),
        )
        .route(
            "/public/trust-center/{slug}/access/{token}/accept",
            route_guard::post(
                Public(
                    "the holder of an approved access link records acceptance of the confidentiality terms before downloading",
                ),
                access_requests::accept_terms,
            )
            .layer(DefaultBodyLimit::max(access_requests::DECISION_BODY_LIMIT)),
        )
        .route(
            "/public/trust-center/{slug}/access/{token}/documents/{id}/download",
            route_guard::get(
                Public(
                    "serves the document version pinned to an approved access link to its holder, after the terms are accepted",
                ),
                access_requests::download,
            ),
        )
        .route(
            "/public/trust-center/{slug}/access/{token}/nda-record",
            route_guard::get(
                Public(
                    "serves the holder of an approved access link their own PDF record of accepting the confidentiality terms",
                ),
                access_requests::public_nda_record,
            ),
        )
}
