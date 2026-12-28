use std::time::Duration;

use super::harness::{
    FIXTURE_PULL_REQUEST, FIXTURE_REPOSITORY_ID, backend, github_connection, github_source, router,
    scratch_pool, signed_in_operator, waiting_for,
};
use super::*;
use crate::jumpcloud_connector::{
    Config as JumpcloudConfig,
    test_support::{FakeJumpCloud, Hold as JumpcloudHold, SYNTHETIC_API_KEY, write_key_file},
};
use crate::slack_connector::tests::contract::{
    FakeSlack, Hold, page as slack_page, token_file_config,
};
use axum::{Extension, Router, http::Method};
use futures_util::future::BoxFuture;
use open_compliance_email_domain::email_domain::resolver::{Answer, DnsResolver, Dnssec, Read};

const POLICY_DATABASE: &str = "OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL";
/// Every Slack writer sits under this path and needs Slack set up (see [`slack_router`]).
const SLACK_ROUTES: &str = "/api/connectors/slack/";
const SLACK_START: &str = "/api/connectors/slack/start";
const SLACK_TOKEN: &str = "xoxp-1111-2222-3333-northwind";
/// Every JumpCloud writer sits under this path and needs JumpCloud set up (see [`jumpcloud_router`]).
const JUMPCLOUD_ROUTES: &str = "/api/connectors/jumpcloud/";
const JUMPCLOUD_CONNECT: &str = "/api/connectors/jumpcloud/connect";
const GITHUB_RETROSPECTIVE_APPROVALS: &str = "/api/connectors/github/retrospective-approvals";
const RUN_GITHUB_SETTINGS_TESTS: &str = "/api/connectors/github/tests/run";
const CUSTOM_DOMAIN_CHECK: &str = "/api/trust-center/custom-domain/check";
const TRUST_CENTER_SETTINGS_UPDATED: &str = "trust_center_settings_updated";

struct Writer {
    name: &'static str,
    method: Method,
    path: &'static str,
    body: fn(&str, &str) -> Value,
    /// The audit event kind the writer records when it succeeds.
    event: Option<&'static str>,
}

fn governance_body(workspace: &str, member: &str) -> Value {
    json!({
        "workspaceId": workspace, "memberId": member, "requestId": "governance-lock",
        "details":{"status":"active","owedTo":"Customer","obligationKind":"contractual","nextReview":"2027-06-01"},
        "kind": "obligation", "title": "Access review", "source": "Contract",
        "requirement": "Review access annually", "ownerMemberId": member, "linkedIds": [],
    })
}

fn register_body(workspace: &str, member: &str) -> Value {
    json!({
        "workspaceId": workspace, "memberId": member, "requestId": "register-lock",
        "kind": "roles", "title": "Coordinator", "details": "Schedule meetings",
        "response": "Review minutes", "ownerMemberId": member, "reviewOn": "2027-01-01",
        "status": "active", "linkedControlIds": []
    })
}

fn import_body(workspace: &str, member: &str) -> Value {
    json!({
        "file": {"workspaceId": workspace, "memberId": member, "csv": "name\nLedger\n"},
        "requestId": "import-lock", "previewDigest": "",
    })
}

fn start_review(workspace: &str, member: &str) -> Value {
    json!({"workspaceId": workspace, "memberId": member, "requestId": "review-lock",
           "systemName": "GitHub", "reviewerMemberId": member, "dueOn": "2027-03-01",
           "source": "connected", "providers": ["github"]})
}

fn vendor_section_body(workspace: &str, member: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":member,"requestId":"section-lock","expectedRevision":0,"items":[]})
}

fn writers() -> [Writer; 335] {
    [
        Writer {
            name: "list a website",
            method: Method::POST,
            path: "/api/websites",
            body: |_, _| json!({"name":"www.example.com"}),
            event: Some("website_added"),
        },
        Writer {
            name: "schedule the website tests",
            method: Method::PUT,
            path: "/api/websites/schedule",
            body: |_, _| json!({"intervalHours":24}),
            event: Some("website_schedule_changed"),
        },
        Writer {
            name: "remove the ticket connection",
            method: Method::DELETE,
            path: "/api/ticket-connection",
            body: |_, _| Value::Null,
            event: None,
        },
        Writer {
            name: "queue workspace recovery export",
            method: Method::POST,
            path: "/api/workspace-exports",
            body: |_, _| Value::Null,
            event: Some("workspace_export_queued"),
        },
        Writer {
            name: "run Clerk MFA check",
            method: Method::POST,
            path: "/api/connectors/clerk/runs",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member}),
            event: Some("clerk_collected"),
        },
        Writer {
            name: "schedule Clerk MFA check",
            method: Method::POST,
            path: "/api/connectors/clerk/schedule",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"enabled":true,"intervalHours":24}),
            event: Some("clerk_schedule_configured"),
        },
        Writer {
            name: "run Doppler checks",
            method: Method::POST,
            path: "/api/connectors/doppler/runs",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member}),
            event: Some("doppler_collected"),
        },
        Writer {
            name: "run Hetzner checks",
            method: Method::POST,
            path: "/api/connectors/hetzner/runs",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member}),
            event: Some("hetzner_collected"),
        },
        Writer {
            name: "schedule Doppler checks",
            method: Method::POST,
            path: "/api/connectors/doppler/schedule",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"enabled":true,"intervalHours":24}),
            event: Some("doppler_schedule_configured"),
        },
        Writer {
            name: "schedule Hetzner checks",
            method: Method::POST,
            path: "/api/connectors/hetzner/schedule",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"enabled":true,"intervalHours":24}),
            event: Some("hetzner_schedule_configured"),
        },
        Writer {
            name: "run Terraform checks",
            method: Method::POST,
            path: "/api/connectors/terraform/runs",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member}),
            event: Some("terraform_collected"),
        },
        Writer {
            name: "schedule Terraform checks",
            method: Method::POST,
            path: "/api/connectors/terraform/schedule",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"enabled":true,"intervalHours":24}),
            event: Some("terraform_schedule_configured"),
        },
        Writer {
            name: "kubernetes/runs",
            method: Method::POST,
            path: "/api/connectors/kubernetes/runs",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member}),
            event: Some("kubernetes_collected"),
        },
        Writer {
            name: "kubernetes/schedule",
            method: Method::POST,
            path: "/api/connectors/kubernetes/schedule",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"intervalHours":24,"enabled":true}),
            event: Some("kubernetes_schedule_configured"),
        },
        Writer {
            name: "workspace/frame-origins",
            method: Method::PUT,
            path: "/api/workspace/frame-origins",
            body: |_, _| json!({"origins":["https://portal.example.org"]}),
            event: Some("frame_origins_changed"),
        },
        Writer {
            name: "finish an embedded sign-in",
            method: Method::POST,
            path: "/api/embed/finish",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "issue an embedded sign-in",
            method: Method::POST,
            path: "/api/v1/embed-links",
            body: |_, member| json!({"memberId":member,"origin":"https://portal.example.org","challenge":crate::access::random_token().unwrap()}),
            event: Some("embed_link_issued"),
        },
        Writer {
            name: "redeem an embedded sign-in",
            method: Method::POST,
            path: "/api/v1/embed-links/redeem",
            body: |_, _| json!({}),
            event: Some("embed_link_redeemed"),
        },
        Writer {
            name: "framework selection",
            method: Method::PUT,
            path: "/api/v1/frameworks/aicpa-soc2",
            body: |_, _| json!({"enabled":true}),
            event: Some("api_token_record_written"),
        },
        Writer {
            name: "delegated record write",
            method: Method::POST,
            path: "/api/v1/policies",
            body: |_, _| json!({"title":"Access","content":"Review access yearly."}),
            event: Some("api_token_record_written"),
        },
        Writer {
            name: "api-tokens",
            method: Method::POST,
            path: "/api/api-tokens",
            body: |_, _| json!({"serviceAccount":true,"name":"Sync","scopes":["read_status"],"requestId":"sync","expiresOn":"2027-01-01"}),
            event: None,
        },
        Writer {
            name: "service-accounts/1/grants/revoke",
            method: Method::POST,
            path: "/api/service-accounts/1/grants/revoke",
            body: |_, _| json!({"kind":"rule","id":"test"}),
            event: None,
        },
        Writer {
            name: "service-accounts/1/revoke",
            method: Method::POST,
            path: "/api/service-accounts/1/revoke",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "service-accounts/1/responsible",
            method: Method::POST,
            path: "/api/service-accounts/1/responsible",
            body: |_, member| json!({"memberId":member}),
            event: None,
        },
        Writer {
            name: "upload a security questionnaire",
            method: Method::POST,
            path: "/api/security-questionnaires",
            body: |workspace, member| {
                json!({"workspaceId":workspace,"memberId":member,"requestId":"lock","title":"Lock",
                       "requester":"Northwind","file":"UXVlc3Rpb24KQmFja3Vwcz8K"})
            },
            event: None,
        },
        Writer {
            name: "import past questionnaire answers",
            method: Method::POST,
            path: "/api/questionnaire-answers/import",
            body: |workspace, member| {
                json!({"questionnaire":{"workspaceId":workspace,"memberId":member,"fileName":"past.csv",
                       "file":"UXVlc3Rpb24sQW5zd2VyCkJhY2t1cHM/LFllcwo=",
                       "sheets":[{"name":"","headerRow":1,"questionColumn":0,"answerColumn":1}]},
                       "requestId":"lock","givenTo":"Northwind","answeredOn":"2024-03-12",
                       "previewDigest":"","accepted":[1]})
            },
            event: None,
        },
        Writer {
            name: "correct an import of questionnaire answers",
            method: Method::PUT,
            path: "/api/questionnaire-answers/imports/1",
            body: |workspace, member| {
                json!({"workspaceId":workspace,"memberId":member,"revision":1,
                       "givenTo":"Northwind","answeredOn":"2024-03-12"})
            },
            event: None,
        },
        Writer {
            name: "undo an import of questionnaire answers",
            method: Method::POST,
            path: "/api/questionnaire-answers/imports/1/undo",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member}),
            event: None,
        },
        Writer {
            name: "decline a visitor questionnaire",
            method: Method::POST,
            path: "/api/security-questionnaires/1/visitor-action",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"action":"decline"}),
            event: None,
        },
        Writer {
            name: "start an access review",
            method: Method::POST,
            path: "/api/access-reviews",
            body: start_review,
            event: None,
        },
        Writer {
            name: "mark a vendor's signal changes as seen",
            method: Method::POST,
            path: "/api/vendors/1/public-signals/changes/seen",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"ids":["1"]}),
            event: None,
        },
        Writer {
            name: "record a change as not carried out",
            method: Method::POST,
            path: "/api/changes/1/not-carried-out",
            body: |_, _| json!({"requestId": "not-carried-out-lock", "reason": "Never done"}),
            event: None,
        },
        Writer {
            name: "record several changes as not carried out",
            method: Method::POST,
            path: "/api/changes/not-carried-out",
            body: |_, _| json!({"requestId": "several-not-carried-out-lock", "reason": "Never done", "changeIds": ["1"]}),
            event: None,
        },
        Writer {
            name: "replace vendor services",
            method: Method::PUT,
            path: "/api/vendors/1/services",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "replace vendor subprocessors",
            method: Method::PUT,
            path: "/api/vendors/1/subprocessors",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "replace vendor agreements",
            method: Method::PUT,
            path: "/api/vendors/1/agreements",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "replace vendor stakeholders",
            method: Method::PUT,
            path: "/api/vendors/1/stakeholders",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "replace vendor ICT contracts",
            method: Method::PUT,
            path: "/api/vendors/1/ict-contracts",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "replace vendor ICT provider",
            method: Method::PUT,
            path: "/api/vendors/1/ict-provider",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "replace vendor ICT subcontractors",
            method: Method::PUT,
            path: "/api/vendors/1/ict-subcontractors",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "replace the DORA register's entity",
            method: Method::PUT,
            path: "/api/vendors/dora-register/entity",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"requestId":"dora-lock","expectedRevision":0,"entity":{}}),
            event: None,
        },
        Writer {
            name: "replace the DORA register's functions",
            method: Method::PUT,
            path: "/api/vendors/dora-register/functions",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "replace the DORA register's group",
            method: Method::PUT,
            path: "/api/vendors/dora-register/group",
            body: vendor_section_body,
            event: None,
        },
        Writer {
            name: "save SAML settings",
            method: Method::PUT,
            path: "/api/workspace/saml",
            body: |_, member| {
                json!({
                    "metadataXml":nornir_auth_saml::test_support::idp_metadata_xml("issuer","https://idp.example.org/sso"),
                    "emailAttribute":"email","nameAttribute":"name","domains":["example.org"],
                    "recoveryMember":member,"enforced":false,"allowIdpInitiated":false
                })
            },
            event: Some("saml_settings_changed"),
        },
        Writer {
            name: "remove SAML settings",
            method: Method::DELETE,
            path: "/api/workspace/saml",
            body: |_, _| json!({"revision":"previous"}),
            event: Some("saml_settings_changed"),
        },
        Writer {
            name: "start a SAML test",
            method: Method::POST,
            path: "/api/workspace/saml/test",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "publish a Trust Center update",
            method: Method::POST,
            path: "/api/trust-center/updates",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "publication",
                    "title": "Privacy notice", "body": "The notice has changed."
                })
            },
            event: Some("trust_center_update_published"),
        },
        Writer {
            name: "plan an audit",
            method: Method::POST,
            path: "/api/audit-programme",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "audit": { "id": "audit-lock", "revision": 0,
                    "framework": "iso27001", "scope": "Platform", "auditType": "Surveillance",
                    "targetStart": "2028-03-01", "targetEnd": "2028-03-15" }
                })
            },
            event: None,
        },
        Writer {
            name: "publish a cookie banner",
            method: Method::PUT,
            path: "/api/cookie-banner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "version": 0,
                    "settings": {
                        "origin": "https://shop.example", "categories": ["analytics"],
                        "texts": [{"language": "en", "title": "Cookies", "message": "Choose cookies"}]
                    }
                })
            },
            event: Some("cookie_banner_published"),
        },
        Writer {
            name: "record a vendor transfer assessment",
            method: Method::POST,
            path: "/api/vendors/1/transfer-assessments",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "transfer-lock",
                    "expectedRevision": 1, "destination": "US", "description": "Hosting",
                    "mechanism": "Contract", "risks": "Disclosure", "safeguards": "Local keys",
                    "residualRisk": "Metadata", "decision": "suspend"
                })
            },
            event: None,
        },
        Writer {
            name: "add a comment",
            method: Method::POST,
            path: "/api/comments",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "comment-lock",
                    "recordKind": "vendor", "recordId": "1", "body": "Sample"
                })
            },
            event: Some("record_comment_added"),
        },
        Writer {
            name: "resolve a comment thread",
            method: Method::POST,
            path: "/api/comments/1/resolve",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("record_comment_thread_resolved"),
        },
        Writer {
            name: "reopen a comment thread",
            method: Method::POST,
            path: "/api/comments/1/reopen",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("record_comment_thread_reopened"),
        },
        Writer {
            name: "edit a comment",
            method: Method::POST,
            path: "/api/comments/1/edit",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "body": "Edited text"}),
            event: Some("record_comment_edited"),
        },
        Writer {
            name: "delete a comment",
            method: Method::POST,
            path: "/api/comments/1/delete",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("record_comment_deleted"),
        },
        Writer {
            name: "attach a file to a comment",
            method: Method::POST,
            path: "/api/comments/1/files",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "save a custom framework draft",
            method: Method::POST,
            path: "/api/framework-packs/editor",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "save-draft",
                    "revision": 0, "publish": false,
                    "document": {"framework":"sample", "name":"Sample", "edition":"",
                        "sourceNote":"", "licenceNote":"", "items":[]}
                })
            },
            event: Some("framework_draft_saved"),
        },
        Writer {
            name: "move to another framework edition",
            method: Method::POST,
            path: "/api/framework-packs/shipped/iso-iec-27001/2022/move",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "move-edition",
                    "from": "2013", "placements": []
                })
            },
            event: Some("framework_edition_moved"),
        },
        Writer {
            name: "decide suggested controls",
            method: Method::POST,
            path: "/api/framework-packs/shipped/iso-iec-27001/2022/control-suggestions",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "decide-suggestion",
                    "accept": true,
                    "suggestions": [{"requirementIdentifier": "A.5.18", "controlId": "1"}]
                })
            },
            event: Some("framework_requirement_mapped"),
        },
        Writer {
            name: "drafting settings",
            method: Method::PUT,
            path: "/api/ai-drafting/settings",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"version":0,"enabled":false,"baseUrl":"https://example.test","model":"sample"}),
            event: Some("ai_drafting_settings_saved"),
        },
        Writer {
            name: "drafting test",
            method: Method::POST,
            path: "/api/ai-drafting/test",
            body: |_, _| json!({}),
            event: Some("ai_drafting_test_requested"),
        },
        Writer {
            name: "drafting answer",
            method: Method::POST,
            path: "/api/ai-drafting/answer",
            body: |_, _| json!({"question":"Sample"}),
            event: Some("ai_answer_requested"),
        },
        Writer {
            name: "draft a questionnaire answer",
            method: Method::POST,
            path: "/api/security-questionnaires/1/questions/1/draft",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"revision":1}),
            event: None,
        },
        Writer {
            name: "drafting policy",
            method: Method::POST,
            path: "/api/ai-drafting/policy",
            body: |_, _| json!({"templateId":"sample"}),
            event: Some("ai_policy_draft_requested"),
        },
        Writer {
            name: "save an evidence form",
            method: Method::POST,
            path: "/api/evidence-forms",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "form",
                    "evidence": {
                        "evidenceOn": "2026-01-01", "controls": [{"id":"1","revision":1}],
                        "answers": {"kind":"not_applicable","form":"board_minutes","reason":"No meeting"}
                    }
                })
            },
            event: None,
        },
        Writer {
            name: "change a directory manager",
            method: Method::PUT,
            path: "/api/program/people/1/manager",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "managerId": null}),
            event: None,
        },
        Writer {
            name: "correct a person added by hand",
            method: Method::PUT,
            path: "/api/program/people/1/details",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "previous": {"displayName": "Person", "email": null, "department": null},
                    "details": {"displayName": "Person Corrected", "email": null, "department": null},
                })
            },
            event: Some("people_person_corrected"),
        },
        Writer {
            name: "undo a person's departure",
            method: Method::POST,
            path: "/api/program/people/1/departure/undo",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("people_departure_undone"),
        },
        Writer {
            name: "record a person's return",
            method: Method::POST,
            path: "/api/program/people/1/departure/return",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "returnedOn": "2026-01-02"}),
            event: Some("people_return_recorded"),
        },
        Writer {
            name: "choose the source of people",
            method: Method::PUT,
            path: "/api/program/people-source",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "provider": "okta"}),
            event: Some("people_source_changed"),
        },
        Writer {
            name: "read the source of people",
            method: Method::POST,
            path: "/api/program/people-source/read",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "decide on accounts in the source of people",
            method: Method::POST,
            path: "/api/program/people-source/decisions",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "provider": "okta",
                    "decision": "here", "accounts": [{"id": "1", "state": "active"}],
                })
            },
            event: Some("people_source_decided"),
        },
        Writer {
            name: "confirm the people list kept by hand",
            method: Method::PUT,
            path: "/api/program/people-source/by-hand",
            body: |_, _| json!({"reason": "Checked with payroll."}),
            event: Some("people_list_confirmed"),
        },
        Writer {
            name: "withdraw the confirmation of the people list",
            method: Method::POST,
            path: "/api/program/people-source/by-hand/withdraw",
            body: |_, _| json!({}),
            event: Some("people_list_confirmation_withdrawn"),
        },
        Writer {
            name: "ask people about their own computers",
            method: Method::PUT,
            path: "/api/program/device-statements/asking",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "asking": true}),
            event: Some("device_statements_requested"),
        },
        Writer {
            name: "decide whether a test applies",
            method: Method::PUT,
            path: "/api/test-catalog/slack.owner-admin-count/applicability",
            body: |_, _| json!({"applies": false, "reason": "Slack is not in use."}),
            event: Some("test_not_applicable"),
        },
        Writer {
            name: "decide whether a requirement applies",
            method: Method::PUT,
            path: "/api/framework-packs/shipped/aicpa-soc2-privacy/2017/requirements/P1.1/applicability",
            body: |_, _| json!({"applies": false, "reason": "No personal data is collected."}),
            event: Some("framework_requirement_not_applicable"),
        },
        Writer {
            name: "choose the level of a framework",
            method: Method::PUT,
            path: "/api/framework-packs/shipped/cmmc/2.0-32cfr170/level",
            body: |_, _| json!({"level": "L2"}),
            event: Some("framework_level_chosen"),
        },
        Writer {
            name: "record a remediation fix",
            method: Method::POST,
            path: "/api/remediations/1/fix",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "documentId": "1", "documentVersion": 1,
                })
            },
            event: None,
        },
        Writer {
            name: "verify a remediation fix",
            method: Method::POST,
            path: "/api/remediations/1/verify",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "send a remediation fix back",
            method: Method::POST,
            path: "/api/remediations/1/send-back",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "reason": "Upload the updated configuration export.",
                })
            },
            event: None,
        },
        Writer {
            name: "close a remediation task",
            method: Method::POST,
            path: "/api/remediations/1/close",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "note": "Connector disconnected; closing without proof.",
                })
            },
            event: None,
        },
        Writer {
            name: "capture one change",
            method: Method::POST,
            path: "/api/connectors/github/capture",
            body: |workspace, _| json!({"workspaceId": workspace, "pullRequest": 10}),
            event: Some("github_evidence_captured"),
        },
        Writer {
            name: "record a GitHub retrospective approval",
            method: Method::POST,
            path: GITHUB_RETROSPECTIVE_APPROVALS,
            body: |workspace, _| {
                json!({
                    "workspaceId": workspace,
                    "repositoryId": FIXTURE_REPOSITORY_ID.to_string(),
                    "pullRequest": 11,
                    "approverLogin": "reviewer",
                    "reason": "Emergency production fix",
                    "approvalUrl": "https://github.com/example/app/pull/11#issuecomment-7"
                })
            },
            event: Some("github_retrospective_approved"),
        },
        Writer {
            name: "capture a window",
            method: Method::POST,
            path: "/api/connectors/github/window",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "from": "2026-01-01T00:00:00Z", "until": "2026-01-02T00:00:00Z",
                })
            },
            event: Some("github_window_collected"),
        },
        Writer {
            name: "configure the schedule",
            method: Method::POST,
            path: "/api/connectors/github/schedule",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "intervalHours": 6, "enabled": false,
                })
            },
            event: Some("github_schedule_configured"),
        },
        Writer {
            name: "assign a remediation",
            method: Method::POST,
            path: "/api/remediations/github",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "request-1",
                    "failureRunId": "1", "failureCheckId": format!("github-approval-{}", "a".repeat(64)),
                    "ownerMemberId": "owner",
                })
            },
            event: None,
        },
        Writer {
            name: "export a check",
            method: Method::POST,
            path: "/api/checks/missing/export",
            body: |workspace, _| json!({"workspaceId": workspace}),
            event: Some("evidence_exported"),
        },
        Writer {
            name: "export a control's evidence",
            method: Method::POST,
            path: "/api/controls/1/evidence-archive",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("evidence_exported"),
        },
        Writer {
            name: "export a framework's evidence",
            method: Method::POST,
            path: "/api/framework-packs/custom/missing/1/evidence-archive",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("evidence_exported"),
        },
        Writer {
            name: "add a control",
            method: Method::POST,
            path: "/api/controls",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "reassign control owners in bulk",
            method: Method::POST,
            path: "/api/controls/reassign-owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "control-owner-lock-1",
                    "controlIds": ["1"],
                    "ownerMemberId": member,
                })
            },
            event: Some("control_revised"),
        },
        Writer {
            name: "request evidence for controls in bulk",
            method: Method::POST,
            path: "/api/controls/evidence-requests",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "control-evidence-lock-1",
                    "controlIds": ["1"],
                    "assigneeMemberId": member,
                    "prompt": "Provide current review evidence.",
                    "dueOn": "2999-12-31",
                })
            },
            event: Some("control_evidence_requested"),
        },
        Writer {
            name: "reassign every matching evidence request",
            method: Method::POST,
            path: "/api/workspace/evidence-requests/reassign",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "register-reassign-lock-1",
                    "matching": {"count": 1},
                    "assigneeMemberId": member,
                    "reason": "Covers the quarter.",
                })
            },
            event: Some("control_evidence_request_reassigned"),
        },
        Writer {
            name: "change the due date of every matching evidence request",
            method: Method::POST,
            path: "/api/workspace/evidence-requests/due-date",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "register-due-lock-1",
                    "matching": {"count": 1},
                    "dueOn": "2999-12-31",
                    "reason": "Covers the quarter.",
                })
            },
            event: Some("control_evidence_request_due_date_changed"),
        },
        Writer {
            name: "reassign policy owners in bulk",
            method: Method::POST,
            path: "/api/program/policies/reassign-owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "policy-owner-lock-1",
                    "policyIds": ["1"],
                    "ownerMemberId": member,
                })
            },
            event: Some("policy_owner_changed"),
        },
        Writer {
            name: "import a policy file as a draft",
            method: Method::POST,
            path: "/api/program/policies/import",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "policy-import-lock-1",
                    "fileName": "policy.md",
                    "fileContent": "IyBQb2xpY3kKClRleHQu",
                })
            },
            event: Some("policy_revision_recorded"),
        },
        Writer {
            name: "issue a policy acknowledgement link",
            method: Method::POST,
            path: "/api/policy-acknowledgements/recipients/1/link",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "acknowledge every listed assigned policy",
            method: Method::POST,
            path: "/api/policy-acknowledgements/acknowledge-all",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "acknowledge-all-lock-1",
                    "assignments": [{"id": "1", "revisionDigest": format!("sha256:{}", "0".repeat(64))}],
                })
            },
            event: Some("policy_acknowledged"),
        },
        Writer {
            name: "assign a policy approver",
            method: Method::POST,
            path: "/api/program/policies/1/revisions/1/participants",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"target":member,"duty":"approver","add":true}),
            event: Some("policy_approver_added"),
        },
        Writer {
            name: "request signatures on a published policy",
            method: Method::POST,
            path: "/api/signature-requests/new",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"policyId":"1","revision":1,"signers":[member]}),
            event: Some("signature_requested"),
        },
        Writer {
            name: "cancel a signature request",
            method: Method::POST,
            path: "/api/signature-requests/1",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"action":"cancel"}),
            event: Some("signature_cancelled"),
        },
        Writer {
            name: "view a document for signing",
            method: Method::POST,
            path: "/api/document-signatures/1",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member}),
            event: Some("policy_signature_viewed"),
        },
        Writer {
            name: "change a policy owner",
            method: Method::POST,
            path: "/api/program/policies/1/owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "policy-single-owner-lock-1",
                    "ownerMemberId": member,
                })
            },
            event: Some("policy_owner_changed"),
        },
        Writer {
            name: "propose a policy exception",
            method: Method::POST,
            path: "/api/program/policies/1/exceptions",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "policy-exception-lock-1",
                    "subject": "Build servers",
                    "reason": "They are replaced next quarter.",
                    "expiresOn": "2999-12-31",
                })
            },
            event: Some("policy_exception_proposed"),
        },
        Writer {
            name: "decide a policy exception",
            method: Method::POST,
            path: "/api/program/policies/1/exceptions/1/decision",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "policy-exception-decision-lock-1",
                    "decision": "approved",
                    "reason": "Agreed until the replacement.",
                })
            },
            event: Some("policy_exception_approved"),
        },
        Writer {
            name: "end a policy exception",
            method: Method::POST,
            path: "/api/program/policies/1/exceptions/1/end",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "policy-exception-end-lock-1",
                })
            },
            event: Some("policy_exception_ended"),
        },
        Writer {
            name: "restore an unlinked policy control",
            method: Method::POST,
            path: "/api/program/policies/1/controls/1/restore",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "unlinkRequestId": "unlink-lock-1",
                })
            },
            event: Some("policy_control_linked"),
        },
        Writer {
            name: "reassign risk owners in bulk",
            method: Method::POST,
            path: "/api/program/risks/reassign-owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "risk-owner-lock-1",
                    "riskIds": ["1"],
                    "ownerMemberId": member,
                })
            },
            event: Some("risk_revised"),
        },
        Writer {
            name: "edit an external finding",
            method: Method::PUT,
            path: "/api/external-findings/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "edit-finding",
                    "title": "Edited finding",
                })
            },
            event: Some("external_finding_updated"),
        },
        Writer {
            name: "set my language",
            method: Method::PUT,
            path: "/api/me/language",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "language": "tr"}),
            event: Some("member_language_changed"),
        },
        Writer {
            name: "change a member's email",
            method: Method::POST,
            path: "/api/members/operator/email",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "requestId": "email-lock-1", "contactEmail": "operator@example.test"}),
            event: Some("member_email_changed"),
        },
        Writer {
            name: "set my name",
            method: Method::PUT,
            path: "/api/me/name",
            body: |_, _| json!({"displayName": "Priya Shah"}),
            event: Some("member_name_changed"),
        },
        Writer {
            name: "set the workspace language",
            method: Method::PUT,
            path: "/api/workspace/language",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "language": "tr"}),
            event: Some("workspace_language_changed"),
        },
        Writer {
            name: "rename the workspace",
            method: Method::PUT,
            path: "/api/workspace/name",
            body: |_, _| json!({"displayName": "Northwind Compliance"}),
            event: Some("workspace_name_changed"),
        },
        Writer {
            name: "set the workspace website",
            method: Method::PUT,
            path: "/api/workspace/website",
            body: |_, _| json!({"website": "https://northwind.example"}),
            event: Some("workspace_website_changed"),
        },
        Writer {
            name: "upload the workspace logo",
            method: Method::PUT,
            path: "/api/workspace/logo",
            body: |_, _| json!({}),
            event: Some("workspace_logo_changed"),
        },
        Writer {
            name: "remove the workspace logo",
            method: Method::DELETE,
            path: "/api/workspace/logo",
            body: |_, _| json!({}),
            event: Some("workspace_logo_changed"),
        },
        Writer {
            name: "map a SCIM group",
            method: Method::PUT,
            path: "/api/workspace/scim",
            body: |workspace, member| {
                json!({"workspaceId":workspace,"memberId":member,
                "requestId":"scim-map","groupId":"1","preset":"approver"})
            },
            event: Some("scim_mapping_changed"),
        },
        Writer {
            name: "create a custom role",
            method: Method::POST,
            path: "/api/workspace/roles",
            body: |workspace, member| {
                json!({"workspaceId":workspace,"memberId":member,"requestId":"custom-role",
                "change":{"action":"create", "name":"Policy decisions",
                "grants":[{"capability":"approval", "reach":"workspace"}]}})
            },
            event: Some("custom_role_created"),
        },
        Writer {
            name: "add a member",
            method: Method::POST,
            path: "/api/members",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "verify the Google Cloud connection",
            method: Method::POST,
            path: "/api/connectors/google-cloud/verify",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "start a Google Cloud run",
            method: Method::POST,
            path: "/api/connectors/google-cloud/runs",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "configure the Google Cloud schedule",
            method: Method::PUT,
            path: "/api/connectors/google-cloud/schedule",
            body: |_, _| json!({"intervalHours": 24, "enabled": true}),
            event: Some("google_cloud_schedule_configured"),
        },
        Writer {
            name: "configure the Azure schedule",
            method: Method::PUT,
            path: "/api/connectors/azure/schedule",
            body: |_, _| json!({"intervalHours": 6, "enabled": false}),
            event: Some(crate::azure::routes::SCHEDULE_CONFIGURED),
        },
        Writer {
            name: "connect Slack",
            method: Method::POST,
            path: "/api/connectors/slack/start",
            body: |_, _| json!({"intervalHours": 24}),
            event: None,
        },
        Writer {
            name: "configure the Slack schedule",
            method: Method::POST,
            path: "/api/connectors/slack/schedule",
            body: |_, _| json!({"intervalHours": 12}),
            event: None,
        },
        Writer {
            name: "verify the Slack connection",
            method: Method::POST,
            path: "/api/connectors/slack/verify",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "run the Slack tests",
            method: Method::POST,
            path: "/api/connectors/slack/run",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "disconnect Slack",
            method: Method::POST,
            path: "/api/connectors/slack/disconnect",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "run the GitHub settings tests",
            method: Method::POST,
            path: RUN_GITHUB_SETTINGS_TESTS,
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "configure the AWS schedule",
            method: Method::POST,
            path: "/api/connectors/aws/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("aws_schedule_configured"),
        },
        Writer {
            name: "let Dependabot's alerts into the register",
            method: Method::POST,
            path: "/api/connectors/github/dependabot-feed",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "enabled": true}),
            event: Some("vulnerability_feed_turned_on"),
        },
        Writer {
            name: "let Amazon Inspector's findings into the register",
            method: Method::POST,
            path: "/api/connectors/aws/inspector-feed",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "enabled": true}),
            event: Some("vulnerability_feed_turned_on"),
        },
        Writer {
            name: "verify the AWS connection",
            method: Method::POST,
            path: "/api/connectors/aws/verify",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "run the AWS tests",
            method: Method::POST,
            path: "/api/connectors/aws/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "add an AWS account",
            method: Method::POST,
            path: "/api/connectors/aws/accounts",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "name": "Staging",
                    "roleArn": "arn:aws:iam::444455556666:role/OpenComplianceReadOnly",
                    "externalId": "synthetic-external-id", "regions": ["eu-west-1"],
                })
            },
            event: Some("aws_account_added"),
        },
        Writer {
            name: "remove an AWS account",
            method: Method::POST,
            path: "/api/connectors/aws/accounts/444455556666/remove",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("aws_account_removed"),
        },
        Writer {
            name: "add accounts of the AWS organization",
            method: Method::POST,
            path: "/api/connectors/aws/organization/accounts",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "accountIds": ["444455556666"],
                    "roleName": "OpenComplianceReadOnly", "externalId": "synthetic-external-id",
                })
            },
            event: Some("aws_account_added"),
        },
        Writer {
            name: "add Azure subscriptions",
            method: Method::POST,
            path: "/api/connectors/azure/subscriptions",
            body: |_, _| json!({"subscriptionIds": ["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c5d"]}),
            event: Some("connector_settings_saved"),
        },
        Writer {
            name: "leave out a Google Cloud project",
            method: Method::POST,
            path: "/api/connectors/google-cloud/exclusions",
            body: |_, _| json!({"resources": ["projects/northwind-sandbox"], "reason": "Sandbox"}),
            event: Some("google_cloud_exclusion_added"),
        },
        Writer {
            name: "read a Google Cloud project again",
            method: Method::POST,
            path: "/api/connectors/google-cloud/exclusions/remove",
            body: |_, _| json!({"resource": "projects/northwind-sandbox"}),
            event: Some("google_cloud_exclusion_removed"),
        },
        Writer {
            name: "configure the Microsoft Entra ID schedule",
            method: Method::PUT,
            path: "/api/connectors/entra/schedule",
            body: |_, _| json!({"intervalHours": 6, "enabled": false}),
            event: Some(crate::entra::routes::SCHEDULE_CONFIGURED),
        },
        Writer {
            name: "run the Microsoft Entra ID test",
            method: Method::POST,
            path: "/api/connectors/entra/runs",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "decide the Microsoft Entra ID roster",
            method: Method::POST,
            path: "/api/connectors/entra/roster/0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01",
            body: |_, _| json!({ "change": "expected" }),
            event: Some(crate::entra::roster::CHANGED),
        },
        Writer {
            name: "run the Okta check",
            method: Method::POST,
            path: "/api/connectors/okta/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("okta_collected"),
        },
        Writer {
            name: "configure the Okta schedule",
            method: Method::POST,
            path: "/api/connectors/okta/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("okta_schedule_configured"),
        },
        Writer {
            name: "decide the Okta roster",
            method: Method::POST,
            path: "/api/connectors/okta/roster/00upriya0shah0000001",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "change": "expected"}),
            event: Some("okta_roster_changed"),
        },
        Writer {
            name: "run the Rippling check",
            method: Method::POST,
            path: "/api/connectors/rippling/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("rippling_collected"),
        },
        Writer {
            name: "configure the Rippling schedule",
            method: Method::POST,
            path: "/api/connectors/rippling/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("rippling_schedule_configured"),
        },
        Writer {
            name: "connect JumpCloud",
            method: Method::POST,
            path: JUMPCLOUD_CONNECT,
            body: |_, _| json!({"intervalHours": 24, "enabled": true}),
            event: Some("jumpcloud_connected"),
        },
        Writer {
            name: "verify the JumpCloud connection",
            method: Method::POST,
            path: "/api/connectors/jumpcloud/verify",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "run the JumpCloud tests",
            method: Method::POST,
            path: "/api/connectors/jumpcloud/runs",
            body: |_, _| json!({}),
            event: Some("jumpcloud_collected"),
        },
        Writer {
            name: "configure the JumpCloud schedule",
            method: Method::POST,
            path: "/api/connectors/jumpcloud/schedule",
            body: |_, _| json!({"intervalHours": 12, "enabled": false}),
            event: Some("jumpcloud_schedule_configured"),
        },
        Writer {
            name: "disconnect JumpCloud",
            method: Method::POST,
            path: "/api/connectors/jumpcloud/disconnect",
            body: |_, _| json!({}),
            event: Some("jumpcloud_disconnected"),
        },
        Writer {
            name: "run the Supabase checks",
            method: Method::POST,
            path: "/api/connectors/supabase/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("supabase_collected"),
        },
        Writer {
            name: "configure the Supabase schedule",
            method: Method::POST,
            path: "/api/connectors/supabase/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("supabase_schedule_configured"),
        },
        Writer {
            name: "run the PostHog checks",
            method: Method::POST,
            path: "/api/connectors/posthog/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("posthog_collected"),
        },
        Writer {
            name: "configure the PostHog schedule",
            method: Method::POST,
            path: "/api/connectors/posthog/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("posthog_schedule_configured"),
        },
        Writer {
            name: "run the Vercel checks",
            method: Method::POST,
            path: "/api/connectors/vercel/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("vercel_collected"),
        },
        Writer {
            name: "configure the Vercel schedule",
            method: Method::POST,
            path: "/api/connectors/vercel/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("vercel_schedule_configured"),
        },
        Writer {
            name: "run the Cloudflare checks",
            method: Method::POST,
            path: "/api/connectors/cloudflare/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("cloudflare_collected"),
        },
        Writer {
            name: "configure the Cloudflare schedule",
            method: Method::POST,
            path: "/api/connectors/cloudflare/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("cloudflare_schedule_configured"),
        },
        Writer {
            name: "run the Netlify checks",
            method: Method::POST,
            path: "/api/connectors/netlify/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("netlify_collected"),
        },
        Writer {
            name: "configure the Netlify schedule",
            method: Method::POST,
            path: "/api/connectors/netlify/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("netlify_schedule_configured"),
        },
        Writer {
            name: "run the Microsoft Intune check",
            method: Method::POST,
            path: "/api/connectors/intune/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("intune_collected"),
        },
        Writer {
            name: "configure the Microsoft Intune schedule",
            method: Method::POST,
            path: "/api/connectors/intune/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("intune_schedule_configured"),
        },
        Writer {
            name: "run the Jamf Pro check",
            method: Method::POST,
            path: "/api/connectors/jamf-pro/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("jamf_pro_collected"),
        },
        Writer {
            name: "configure the Jamf Pro schedule",
            method: Method::POST,
            path: "/api/connectors/jamf-pro/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("jamf_pro_schedule_configured"),
        },
        Writer {
            name: "run the Kandji (Iru) check",
            method: Method::POST,
            path: "/api/connectors/kandji/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("kandji_collected"),
        },
        Writer {
            name: "configure the Kandji (Iru) schedule",
            method: Method::POST,
            path: "/api/connectors/kandji/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("kandji_schedule_configured"),
        },
        Writer {
            name: "run the CrowdStrike Falcon check",
            method: Method::POST,
            path: "/api/connectors/crowdstrike-falcon/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("crowdstrike_falcon_collected"),
        },
        Writer {
            name: "configure the CrowdStrike Falcon schedule",
            method: Method::POST,
            path: "/api/connectors/crowdstrike-falcon/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("crowdstrike_falcon_schedule_configured"),
        },
        Writer {
            name: "run the Microsoft Defender for Endpoint check",
            method: Method::POST,
            path: "/api/connectors/microsoft-defender-endpoint/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("microsoft_defender_endpoint_collected"),
        },
        Writer {
            name: "configure the Microsoft Defender for Endpoint schedule",
            method: Method::POST,
            path: "/api/connectors/microsoft-defender-endpoint/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("microsoft_defender_endpoint_schedule_configured"),
        },
        Writer {
            name: "run the Datadog check",
            method: Method::POST,
            path: "/api/connectors/datadog/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("datadog_collected"),
        },
        Writer {
            name: "configure the Datadog schedule",
            method: Method::POST,
            path: "/api/connectors/datadog/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("datadog_schedule_configured"),
        },
        Writer {
            name: "run the KnowBe4 check",
            method: Method::POST,
            path: "/api/connectors/knowbe4/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("knowbe4_collected"),
        },
        Writer {
            name: "configure the KnowBe4 schedule",
            method: Method::POST,
            path: "/api/connectors/knowbe4/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("knowbe4_schedule_configured"),
        },
        Writer {
            name: "run the 1Password check",
            method: Method::POST,
            path: "/api/connectors/onepassword/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("onepassword_collected"),
        },
        Writer {
            name: "configure the 1Password schedule",
            method: Method::POST,
            path: "/api/connectors/onepassword/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("onepassword_schedule_configured"),
        },
        Writer {
            name: "run the PagerDuty checks",
            method: Method::POST,
            path: "/api/connectors/pagerduty/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("pagerduty_collected"),
        },
        Writer {
            name: "configure the PagerDuty schedule",
            method: Method::POST,
            path: "/api/connectors/pagerduty/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("pagerduty_schedule_configured"),
        },
        Writer {
            name: "run the BambooHR check",
            method: Method::POST,
            path: "/api/connectors/bamboohr/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("bamboohr_collected"),
        },
        Writer {
            name: "configure the BambooHR schedule",
            method: Method::POST,
            path: "/api/connectors/bamboohr/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("bamboohr_schedule_configured"),
        },
        Writer {
            name: "run the HiBob check",
            method: Method::POST,
            path: "/api/connectors/hibob/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("hibob_collected"),
        },
        Writer {
            name: "configure the HiBob schedule",
            method: Method::POST,
            path: "/api/connectors/hibob/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("hibob_schedule_configured"),
        },
        Writer {
            name: "run the Deel check",
            method: Method::POST,
            path: "/api/connectors/deel/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("deel_collected"),
        },
        Writer {
            name: "configure the Deel schedule",
            method: Method::POST,
            path: "/api/connectors/deel/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("deel_schedule_configured"),
        },
        Writer {
            name: "run the Jira Cloud check",
            method: Method::POST,
            path: "/api/connectors/jira/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("jira_collected"),
        },
        Writer {
            name: "configure the Jira Cloud schedule",
            method: Method::POST,
            path: "/api/connectors/jira/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("jira_schedule_configured"),
        },
        Writer {
            name: "run the Linear check",
            method: Method::POST,
            path: "/api/connectors/linear/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("linear_collected"),
        },
        Writer {
            name: "configure the Linear schedule",
            method: Method::POST,
            path: "/api/connectors/linear/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("linear_schedule_configured"),
        },
        Writer {
            name: "run the Snyk check",
            method: Method::POST,
            path: "/api/connectors/snyk/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("snyk_collected"),
        },
        Writer {
            name: "configure the Snyk schedule",
            method: Method::POST,
            path: "/api/connectors/snyk/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("snyk_schedule_configured"),
        },
        Writer {
            name: "run the Sophos Central check",
            method: Method::POST,
            path: "/api/connectors/sophos-central/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("sophos_central_collected"),
        },
        Writer {
            name: "configure the Sophos Central schedule",
            method: Method::POST,
            path: "/api/connectors/sophos-central/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("sophos_central_schedule_configured"),
        },
        Writer {
            name: "run the Snowflake check",
            method: Method::POST,
            path: "/api/connectors/snowflake/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("snowflake_collected"),
        },
        Writer {
            name: "configure the Snowflake schedule",
            method: Method::POST,
            path: "/api/connectors/snowflake/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("snowflake_schedule_configured"),
        },
        Writer {
            name: "run the Tenable VM check",
            method: Method::POST,
            path: "/api/connectors/tenable-vm/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("tenable_vm_collected"),
        },
        Writer {
            name: "configure the Tenable VM schedule",
            method: Method::POST,
            path: "/api/connectors/tenable-vm/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("tenable_vm_schedule_configured"),
        },
        Writer {
            name: "run the Qualys VMDR check",
            method: Method::POST,
            path: "/api/connectors/qualys-vmdr/runs",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("qualys_vmdr_collected"),
        },
        Writer {
            name: "configure the Qualys VMDR schedule",
            method: Method::POST,
            path: "/api/connectors/qualys-vmdr/schedule",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalHours": 6, "enabled": false}),
            event: Some("qualys_vmdr_schedule_configured"),
        },
        Writer {
            name: "record a control review",
            method: Method::POST,
            path: "/api/controls/1/reviews",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "review-1",
                    "expectedRevision": 1, "outcome": "confirmed_unchanged", "note": "Checked with the owner.",
                })
            },
            event: Some("control_reviewed"),
        },
        Writer {
            name: "unlink a document from a control",
            method: Method::DELETE,
            path: "/api/controls/1/document-pins/1",
            body: |_, _| json!({}),
            event: Some("control_evidence_removed"),
        },
        Writer {
            name: "confirm a document for a changed control",
            method: Method::POST,
            path: "/api/controls/1/document-pins/1/confirm",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"expectedRevision":1}),
            event: Some("control_evidence_confirmed"),
        },
        Writer {
            name: "unlink a check from a control",
            method: Method::DELETE,
            path: "/api/controls/1/evidence-links/1",
            body: |_, _| json!({}),
            event: Some("control_evidence_removed"),
        },
        Writer {
            name: "set a control's review interval",
            method: Method::PUT,
            path: "/api/controls/1/review-interval",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "intervalMonths": 12}),
            event: None,
        },
        Writer {
            name: "change a test setting",
            method: Method::PUT,
            path: "/api/test-catalog/google-workspace.all-users-2sv/settings/excluded_accounts",
            body: |_, _| json!({"state": "none"}),
            event: Some("test_setting_changed"),
        },
        Writer {
            name: "define a custom rule",
            method: Method::POST,
            path: "/api/custom-rules",
            body: |_, _| {
                json!({
                    "requestId": "rule-1", "id": "backups.restore-tested",
                    "title": "Backup restore test",
                    "description": "Restores the latest backup into a scratch environment.",
                    "passesWhen": "The restore finished and the data matched.",
                    "failsWhen": "The restore failed.", "cadenceHours": 24,
                })
            },
            event: Some("custom_rule_created"),
        },
        Writer {
            name: "edit a custom rule",
            method: Method::POST,
            path: "/api/custom-rules/backups.restore-tested/versions",
            body: |_, _| {
                json!({
                    "requestId": "rule-edit-1", "version": 1,
                    "title": "Backup restore drill",
                    "description": "Restores the latest backup into a scratch environment.",
                    "passesWhen": "The restore finished and the data matched.",
                    "failsWhen": "The restore failed.", "cadenceHours": 48,
                })
            },
            event: Some("custom_rule_revised"),
        },
        Writer {
            name: "create a custom test on connected data",
            method: Method::POST,
            path: "/api/custom-tests",
            body: |_, _| {
                json!({
                    "requestId": "custom-test-1", "title": "Repositories are private",
                    "conditions": {
                        "source": "github_repositories", "appliesTo": [], "match": "all",
                        "passesWhen": [{"field": "visibility", "operator": "is", "value": "private"}],
                    },
                    "controlIds": [],
                })
            },
            event: Some("custom_rule_created"),
        },
        Writer {
            name: "edit a custom test on connected data",
            method: Method::POST,
            path: "/api/custom-tests/custom.repositories-are-private/versions",
            body: |_, _| {
                json!({
                    "requestId": "custom-test-edit-1", "version": 1,
                    "title": "Repositories are not archived",
                    "conditions": {
                        "source": "github_repositories", "appliesTo": [], "match": "all",
                        "passesWhen": [{"field": "archived", "operator": "is", "value": "false"}],
                    },
                    "controlIds": [],
                })
            },
            event: Some("custom_rule_revised"),
        },
        Writer {
            name: "retire a custom rule",
            method: Method::POST,
            path: "/api/custom-rules/backups.restore-tested/retire",
            body: |_, _| json!({"requestId": "rule-retire-1"}),
            event: Some("custom_rule_retired"),
        },
        Writer {
            name: "import risks",
            method: Method::POST,
            path: "/api/program/risks/import/apply",
            body: import_body,
            event: None,
        },
        Writer {
            name: "import vendors",
            method: Method::POST,
            path: "/api/vendors/import/apply",
            body: import_body,
            event: None,
        },
        Writer {
            name: "import assets",
            method: Method::POST,
            path: "/api/assets/import/apply",
            body: import_body,
            event: None,
        },
        Writer {
            name: "import people",
            method: Method::POST,
            path: "/api/program/policy-audience/people/import/apply",
            body: import_body,
            event: None,
        },
        Writer {
            name: "record an asset",
            method: Method::POST,
            path: "/api/assets",
            body: |_, _| {
                json!({
                    "requestId": "asset-lock-1", "name": "Policy lock system",
                    "reviewDueOn": "2027-01-10",
                })
            },
            event: Some("asset_recorded"),
        },
        Writer {
            name: "update an asset",
            method: Method::PUT,
            path: "/api/assets/1",
            body: |_, _| json!({"classification": ["production"]}),
            event: Some("asset_updated"),
        },
        Writer {
            name: "reassign asset owners",
            method: Method::POST,
            path: "/api/assets/reassign-owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "asset-owner-lock-1",
                    "assetIds": ["1"], "ownerMemberId": member,
                })
            },
            event: Some("asset_updated"),
        },
        Writer {
            name: "set asset scopes",
            method: Method::POST,
            path: "/api/assets/assign-scope",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "asset-scope-lock-1",
                    "assetIds": ["1"], "scopeEntryId": "1",
                })
            },
            event: Some("asset_updated"),
        },
        Writer {
            name: "retire an asset",
            method: Method::POST,
            path: "/api/assets/1/retire",
            body: |_, _| json!({}),
            event: Some("asset_retired"),
        },
        Writer {
            name: "leave an asset out of the tests",
            method: Method::PUT,
            path: "/api/assets/1/tests",
            body: |_, _| json!({"tested": false, "reason": "A trial database."}),
            event: Some("asset_left_out_of_tests"),
        },
        Writer {
            name: "create a free-form task",
            method: Method::POST,
            path: "/api/work-items/ad-hoc",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "ad-hoc-lock-1",
                    "title": "Policy lock task", "ownerMemberId": member,
                    "dueOn": "2099-01-10", "repeat": "none",
                })
            },
            event: Some("ad_hoc_task_created"),
        },
        Writer {
            name: "edit a free-form task",
            method: Method::PUT,
            path: "/api/work-items/ad-hoc/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "expectedVersion": 1,
                    "title": "Policy lock task", "ownerMemberId": member,
                    "dueOn": "2099-01-10", "repeat": "none",
                })
            },
            event: Some("ad_hoc_task_updated"),
        },
        Writer {
            name: "complete a free-form task",
            method: Method::POST,
            path: "/api/work-items/ad-hoc/1/complete",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("ad_hoc_task_completed"),
        },
        Writer {
            name: "mark a free-form task not relevant",
            method: Method::POST,
            path: "/api/work-items/ad-hoc/1/not-relevant",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "justification": "Lock test"}),
            event: Some("work_marked_not_relevant"),
        },
        Writer {
            name: "create a vulnerability",
            method: Method::POST,
            path: "/api/vulnerabilities",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "vuln-lock-1",
                    "source": "manual", "title": "Policy lock finding",
                    "severity": "high", "foundAt": "2026-01-10", "ownerMemberId": member,
                })
            },
            event: Some("vulnerability_created"),
        },
        Writer {
            name: "change a vulnerability owner",
            method: Method::POST,
            path: "/api/vulnerabilities/1/owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": "vuln-owner-lock-1", "ownerMemberId": member,
                })
            },
            event: Some("vulnerability_updated"),
        },
        Writer {
            name: "reassign vulnerability owners in bulk",
            method: Method::POST,
            path: "/api/vulnerabilities/reassign-owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": "vuln-bulk-owner-lock-1",
                    "vulnerabilityIds": ["1"], "ownerMemberId": member,
                })
            },
            event: Some("vulnerability_updated"),
        },
        Writer {
            name: "change vulnerability statuses in bulk",
            method: Method::POST,
            path: "/api/vulnerabilities/change-status",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": "vuln-bulk-status-lock-1",
                    "vulnerabilityIds": ["1"], "status": "in_progress",
                })
            },
            event: Some("vulnerability_updated"),
        },
        Writer {
            name: "update vulnerability policy",
            method: Method::POST,
            path: "/api/vulnerabilities/policy",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "vuln-policy-lock-1",
                    "criticalDays": 30, "highDays": 30, "mediumDays": 90, "lowDays": 180,
                    "defaultSeverityScale": "cvss_v3", "closeMissingOnCompleteScan": false,
                })
            },
            event: Some("vulnerability_policy_updated"),
        },
        Writer {
            name: "apply a vulnerability CSV import",
            method: Method::POST,
            path: "/api/vulnerabilities/import/apply",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "vuln-import-lock-1",
                    "source": "scanner_import", "scannerName": "trivy", "scanComplete": false,
                    "csv": "title,severity,found_at\nSample CVE,high,2026-01-10\n",
                })
            },
            event: Some("vulnerability_imported"),
        },
        Writer {
            name: "record an incident",
            method: Method::POST,
            path: "/api/incidents",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "incident-lock-1",
                    "title": "Policy lock incident",
                    "description": "Checks the sign-in policy lock on incident creation.",
                    "kind": "security", "severity": "low",
                    "detectedAt": "2026-12-01T10:00:00Z",
                    "ownerMemberId": member,
                })
            },
            event: Some("incident_created"),
        },
        Writer {
            name: "accept a residual risk as its owner",
            method: Method::POST,
            path: "/api/program/risks/1/owner-acceptance",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": "owner-accept-1", "expectedRevision": 1,
                })
            },
            event: None,
        },
        Writer {
            name: "record a risk review",
            method: Method::POST,
            path: "/api/program/risks/1/reviews",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": "review-1", "expectedRevision": 1,
                    "kind": "reviewed", "nextReviewOn": null,
                })
            },
            event: Some("risk_reviewed"),
        },
        Writer {
            name: "withdraw a pending risk acceptance proposal",
            method: Method::POST,
            path: "/api/program/risks/1/acceptances/1/withdraw",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": "withdraw-acceptance-1",
                })
            },
            event: Some("risk_acceptance_withdrawn"),
        },
        Writer {
            name: "unlink a treatment control",
            method: Method::POST,
            path: "/api/program/risks/1/treatment-controls/1/unlink",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": "unlink-1",
                })
            },
            event: None,
        },
        Writer {
            name: "link assets to a risk",
            method: Method::POST,
            path: "/api/program/risks/1/assets",
            body: |_, _| json!({"assetIds": ["1"]}),
            event: None,
        },
        Writer {
            name: "unlink an asset from a risk",
            method: Method::DELETE,
            path: "/api/program/risks/1/assets/1",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "link risks to an asset",
            method: Method::POST,
            path: "/api/assets/1/risks",
            body: |_, _| json!({"riskIds": ["1"]}),
            event: None,
        },
        Writer {
            name: "create a migration upload session",
            method: Method::POST,
            path: "/api/migrations/uploads",
            body: |_, _| json!({"sourcePlatform": "ciso_assistant", "fileName": "lock.tar.gz"}),
            event: None,
        },
        Writer {
            name: "save an assessment",
            method: Method::POST,
            path: "/api/privacy-assessments",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "select an assessment",
            method: Method::PUT,
            path: "/api/privacy-assessments/selection",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "approve an assessment",
            method: Method::POST,
            path: "/api/privacy-assessments/approval",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "record a processing activity",
            method: Method::POST,
            path: "/api/processing-activities",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "ropa-lock-1",
                    "name": "Customer billing",
                    "purpose": "Process customer invoices.",
                    "role": "controller",
                    "ownerMemberId": member,
                    "reviewIntervalDays": 365,
                })
            },
            event: Some("processing_activity_created"),
        },
        Writer {
            name: "confirm installation identity",
            method: Method::POST,
            path: "/api/installation/identity",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "mode": "production"}),
            event: Some("installation_identity_confirmed"),
        },
        Writer {
            name: "record a restore drill",
            method: Method::POST,
            path: "/api/recovery/drills",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "drill-lock-1",
                    "performedAt": "2026-12-07T09:00:00Z",
                    "sourceBackupDigest": "a".repeat(64),
                    "verifyRecoveryResult": {
                        "database": "current",
                        "transientSignIn": "absent",
                        "privateEvidence": "not_referenced"
                    },
                    "durationSeconds": 30
                })
            },
            event: Some("restore_drill_recorded"),
        },
        Writer {
            name: "attach a restore drill to a control",
            method: Method::POST,
            path: "/api/controls/1/restore-drills",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "restoreDrillId": "1"}),
            event: None,
        },
        Writer {
            name: "connect Render",
            method: Method::POST,
            path: "/api/connectors/render/connect",
            body: |_, _| json!({}),
            event: Some("render_connected"),
        },
        Writer {
            name: "verify the Render connection",
            method: Method::POST,
            path: "/api/connectors/render/verify",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "run the Render checks",
            method: Method::POST,
            path: "/api/connectors/render/runs",
            body: |_, _| json!({}),
            event: Some("render_collected"),
        },
        Writer {
            name: "configure the Render schedule",
            method: Method::POST,
            path: "/api/connectors/render/schedule",
            body: |_, _| json!({"intervalHours": 24, "enabled": true}),
            event: Some("render_schedule_configured"),
        },
        Writer {
            name: "disconnect Render",
            method: Method::POST,
            path: "/api/connectors/render/disconnect",
            body: |_, _| json!({}),
            event: Some("render_disconnected"),
        },
        Writer {
            name: "connect DigitalOcean",
            method: Method::POST,
            path: "/api/connectors/digitalocean/connect",
            body: |_, _| json!({}),
            event: Some("digitalocean_connected"),
        },
        Writer {
            name: "verify the DigitalOcean connection",
            method: Method::POST,
            path: "/api/connectors/digitalocean/verify",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "run the DigitalOcean checks",
            method: Method::POST,
            path: "/api/connectors/digitalocean/runs",
            body: |_, _| json!({}),
            event: Some("digitalocean_collected"),
        },
        Writer {
            name: "configure the DigitalOcean schedule",
            method: Method::POST,
            path: "/api/connectors/digitalocean/schedule",
            body: |_, _| json!({"intervalHours": 24, "enabled": true}),
            event: Some("digitalocean_schedule_configured"),
        },
        Writer {
            name: "disconnect DigitalOcean",
            method: Method::POST,
            path: "/api/connectors/digitalocean/disconnect",
            body: |_, _| json!({}),
            event: Some("digitalocean_disconnected"),
        },
        Writer {
            name: "connect MongoDB Atlas",
            method: Method::POST,
            path: "/api/connectors/mongodb-atlas/connect",
            body: |_, _| json!({}),
            event: Some("mongodb_atlas_connected"),
        },
        Writer {
            name: "verify the MongoDB Atlas connection",
            method: Method::POST,
            path: "/api/connectors/mongodb-atlas/verify",
            body: |_, _| json!({}),
            event: None,
        },
        Writer {
            name: "run the MongoDB Atlas checks",
            method: Method::POST,
            path: "/api/connectors/mongodb-atlas/runs",
            body: |_, _| json!({}),
            event: Some("mongodb_atlas_collected"),
        },
        Writer {
            name: "configure the MongoDB Atlas schedule",
            method: Method::POST,
            path: "/api/connectors/mongodb-atlas/schedule",
            body: |_, _| json!({"intervalHours": 24, "enabled": true}),
            event: Some("mongodb_atlas_schedule_configured"),
        },
        Writer {
            name: "disconnect MongoDB Atlas",
            method: Method::POST,
            path: "/api/connectors/mongodb-atlas/disconnect",
            body: |_, _| json!({}),
            event: Some("mongodb_atlas_disconnected"),
        },
        Writer {
            name: "configure the Azure DevOps schedule",
            method: Method::POST,
            path: "/api/connectors/azure-devops/schedule",
            body: |_, _| json!({"intervalHours": 24, "enabled": false}),
            event: Some("azure_devops_schedule_configured"),
        },
        Writer {
            name: "disconnect Azure DevOps",
            method: Method::POST,
            path: "/api/connectors/azure-devops/disconnect",
            body: |_, _| json!({}),
            event: Some("azure_devops_disconnected"),
        },
        Writer {
            name: "trigger an Azure DevOps run",
            method: Method::POST,
            path: "/api/connectors/azure-devops/runs",
            body: |_, _| json!({}),
            event: Some("azure_devops_collected"),
        },
        Writer {
            name: "decide an Azure DevOps repository",
            method: Method::POST,
            path: "/api/connectors/azure-devops/repositories/repo-1",
            body: |_, _| json!({"decision": "selected", "productionBranch": "main"}),
            event: Some("azure_devops_repository_decided"),
        },
        Writer {
            name: "record an Azure DevOps retrospective approval",
            method: Method::POST,
            path: "/api/connectors/azure-devops/retrospective-approvals",
            body: |_, _| {
                json!({
                    "repositoryId": "repo-1",
                    "pullRequestId": 1,
                    "approverAdoId": "reviewer-1",
                    "reason": "Emergency production fix"
                })
            },
            event: Some("azure_devops_retrospective_approved"),
        },
        Writer {
            name: "configure the Bitbucket schedule",
            method: Method::POST,
            path: "/api/connectors/bitbucket/schedule",
            body: |_, _| json!({"intervalHours": 24, "scheduleEnabled": false}),
            event: Some("bitbucket_schedule_configured"),
        },
        Writer {
            name: "disconnect Bitbucket",
            method: Method::POST,
            path: "/api/connectors/bitbucket/disconnect",
            body: |_, _| json!({}),
            event: Some("bitbucket_disconnected"),
        },
        Writer {
            name: "decide a Bitbucket repository",
            method: Method::POST,
            path: "/api/connectors/bitbucket/repositories/%7Brepo-1%7D",
            body: |_, _| json!({"decision": "selected", "productionBranch": "main"}),
            event: Some("bitbucket_repository_decided"),
        },
        Writer {
            name: "record a Bitbucket retrospective approval",
            method: Method::POST,
            path: "/api/connectors/bitbucket/retrospective-approvals",
            body: |_, _| {
                json!({
                    "repositoryUuid": "{repo-1}",
                    "pullRequestId": 1,
                    "approverBitbucketUuid": "{reviewer-1}",
                    "reason": "Emergency production fix"
                })
            },
            event: Some("bitbucket_retrospective_approved"),
        },
        Writer {
            name: "record Bitbucket manual evidence",
            method: Method::POST,
            path: "/api/connectors/bitbucket/manual-evidence",
            body: |_, _| {
                json!({
                    "ruleId": "bitbucket-workspace-2fa-required",
                    "targetId": "northwind",
                    "title": "Workspace 2FA settings export",
                    "evidenceDate": "2026-12-01",
                    "custodianRef": "security@northwind.example",
                    "digest": format!("sha256:{}", "a".repeat(64)),
                    "outcome": "passed"
                })
            },
            event: Some("bitbucket_manual_evidence_recorded"),
        },
        Writer {
            name: "configure the GitLab schedule",
            method: Method::POST,
            path: "/api/connectors/gitlab/schedule",
            body: |_, _| json!({"intervalHours": 24, "enabled": false}),
            event: Some("gitlab_schedule_configured"),
        },
        Writer {
            name: "disconnect GitLab",
            method: Method::POST,
            path: "/api/connectors/gitlab/disconnect",
            body: |_, _| json!({}),
            event: Some("gitlab_disconnected"),
        },
        Writer {
            name: "record a GitLab retrospective approval",
            method: Method::POST,
            path: "/api/connectors/gitlab/retrospective-approvals",
            body: |_, _| {
                json!({
                    "projectId": 101,
                    "mergeRequestIid": 7,
                    "approverGitlabUsername": "reviewer",
                    "reason": "Emergency production fix"
                })
            },
            event: Some("gitlab_retrospective_approved"),
        },
        Writer {
            name: "update Prowler import settings",
            method: Method::PUT,
            path: "/api/prowler-imports/settings",
            body: |_, _| {
                json!({
                    "awsAccountId": "111122223333",
                    "expectedChecks": ["s3_account_level_public_access_blocks"],
                    "expectedRegions": ["us-east-1"],
                    "expectedServices": ["s3"],
                })
            },
            event: Some("prowler_import_settings_updated"),
        },
        Writer {
            name: "import a Prowler scan",
            method: Method::POST,
            path: "/api/prowler-imports",
            body: |_, _| json!([]),
            event: None,
        },
        Writer {
            name: "decide a Prowler framework suggestion",
            method: Method::POST,
            path: "/api/prowler-imports/1/framework-suggestions/1/decision",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "prowler-suggestion-lock-1",
                    "decision": "dismiss",
                })
            },
            event: None,
        },
        Writer {
            name: "create an ISO 27001 SoA draft",
            method: Method::POST,
            path: "/api/iso-27001/soa-versions",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "iso-soa-lock-1",
                })
            },
            event: Some("iso27001_soa_draft_created"),
        },
        Writer {
            name: "seed an ISO 27001 SoA draft from adopted controls",
            method: Method::POST,
            path: "/api/iso-27001/soa-versions/seed-from-adopted",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "iso-soa-seed-lock-1",
                })
            },
            event: Some("iso27001_soa_draft_created"),
        },
        Writer {
            name: "update an ISO 27001 SoA draft",
            method: Method::PUT,
            path: "/api/iso-27001/soa-versions/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "expectedRevision": 1,
                    "title": "Updated SoA title",
                    "entries": [],
                })
            },
            event: Some("iso27001_soa_draft_updated"),
        },
        Writer {
            name: "approve an ISO 27001 SoA draft",
            method: Method::POST,
            path: "/api/iso-27001/soa-versions/1/approve",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "iso-soa-approve-lock-1",
                    "expectedRevision": 1,
                    "singleOperator": true,
                })
            },
            event: Some("iso27001_soa_approved"),
        },
        Writer {
            name: "export an ISO 27001 SoA version",
            method: Method::POST,
            path: "/api/iso-27001/soa-versions/1/export",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                })
            },
            event: Some("iso27001_soa_exported"),
        },
        Writer {
            name: "save a company profile step",
            method: Method::PUT,
            path: "/api/program/profile",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "expectedRevision": 0,
                    "step": "company",
                    "answers": {"markets": ["eu"]},
                })
            },
            event: Some("program_profile_updated"),
        },
        Writer {
            name: "update the risk assessment method",
            method: Method::PUT,
            path: "/api/program/risks/method",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "expectedRevision": 0,
                    "title": "Risk criteria",
                    "likelihoodCriteria": {"low": "Rare", "medium": "Possible", "high": "Likely"},
                    "impactCriteria": {"low": "Minor", "medium": "Moderate", "high": "Severe"},
                    "ratingMatrixNote": "Likelihood x impact.",
                    "acceptanceCriteria": "High risks require approval.",
                    "reviewCadenceNote": "Reviewed annually.",
                })
            },
            event: Some("risk_method_updated"),
        },
        Writer {
            name: "create a risk treatment plan item",
            method: Method::POST,
            path: "/api/program/risks/1/treatment-items",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "treatment-item-lock-1",
                    "title": "Rotate keys",
                    "ownerMemberId": member,
                    "dueOn": "2027-01-15",
                })
            },
            event: Some("risk_treatment_item_created"),
        },
        Writer {
            name: "update a risk treatment plan item",
            method: Method::PUT,
            path: "/api/program/risks/1/treatment-items/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "expectedRevision": 1,
                    "title": "Rotate keys",
                    "ownerMemberId": member,
                    "dueOn": "2027-01-15",
                    "status": "in_progress",
                })
            },
            event: Some("risk_treatment_item_updated"),
        },
        Writer {
            name: "complete a risk treatment plan item",
            method: Method::POST,
            path: "/api/program/risks/1/treatment-items/1/complete",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "expectedRevision": 1,
                })
            },
            event: Some("risk_treatment_item_updated"),
        },
        Writer {
            name: "create a frozen risk assessment snapshot",
            method: Method::POST,
            path: "/api/program/risks/snapshots",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "risk-snapshot-lock-1",
                    "title": "Q4 snapshot",
                })
            },
            event: Some("risk_snapshot_created"),
        },
        Writer {
            name: "export a frozen risk assessment snapshot",
            method: Method::POST,
            path: "/api/program/risks/snapshots/1/export",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                })
            },
            event: Some("risk_snapshot_exported"),
        },
        Writer {
            name: "create a governance record",
            method: Method::POST,
            path: "/api/governance",
            body: governance_body,
            event: Some("governance_recorded"),
        },
        Writer {
            name: "revise a governance record",
            method: Method::PUT,
            path: "/api/governance/1",
            body: |workspace, member| {
                let mut input = governance_body(workspace, member);
                input["expectedRevision"] = json!(1);
                input
            },
            event: Some("governance_recorded"),
        },
        Writer {
            name: "create an ISMS register record",
            method: Method::POST,
            path: "/api/iso-27001/registers",
            body: register_body,
            event: Some("isms_register_recorded"),
        },
        Writer {
            name: "revise an ISMS register record",
            method: Method::PUT,
            path: "/api/iso-27001/registers/1",
            body: |workspace, member| {
                let mut input = register_body(workspace, member);
                input["expectedRevision"] = json!(1);
                input
            },
            event: Some("isms_register_recorded"),
        },
        Writer {
            name: "dismiss an ISMS register suggestion",
            method: Method::PUT,
            path: "/api/iso-27001/registers/suggestions/dismissals",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "kind": "parties",
                    "source": "profile:customers", "dismissed": true
                })
            },
            event: Some("isms_register_suggestion_dismissed"),
        },
        Writer {
            name: "approve an ISMS register",
            method: Method::POST,
            path: "/api/iso-27001/registers/approvals",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": "isms-register-approve-lock-1", "kind": "context",
                    "expectedDigest": "0".repeat(64)
                })
            },
            event: Some("isms_register_approved"),
        },
        Writer {
            name: "export an ISMS register",
            method: Method::POST,
            path: "/api/iso-27001/registers/exports",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "kind": "context",
                    "format": "pdf"
                })
            },
            event: Some("isms_register_exported"),
        },
        Writer {
            name: "start a SOC 2 document",
            method: Method::POST,
            path: "/api/soc2-documents",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "soc2-document-lock",
                    "kind": "system_description", "reportType": "type2", "engagementId": null,
                    "details": {}
                })
            },
            event: Some("soc2_document_saved"),
        },
        Writer {
            name: "revise a SOC 2 document",
            method: Method::PUT,
            path: "/api/soc2-documents/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "soc2-revise-lock",
                    "expectedRevision": 1, "title": "System description", "details": {}
                })
            },
            event: Some("soc2_document_saved"),
        },
        Writer {
            name: "approve a SOC 2 document",
            method: Method::POST,
            path: "/api/soc2-documents/1/approval",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "expectedRevision": 1}),
            event: Some("soc2_document_approved"),
        },
        Writer {
            name: "add a signed SOC 2 document",
            method: Method::POST,
            path: "/api/soc2-documents/1/signed-copies",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "revision": 1,
                    "documentId": "1", "documentVersion": 1
                })
            },
            event: Some("soc2_document_signed_copy_added"),
        },
        Writer {
            name: "withdraw a signed SOC 2 document",
            method: Method::POST,
            path: "/api/soc2-documents/1/signed-copies/1/withdraw",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("soc2_document_signed_copy_withdrawn"),
        },
        Writer {
            name: "export a SOC 2 document",
            method: Method::POST,
            path: "/api/soc2-documents/1/exports",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member, "revision": 1, "format": "docx"}),
            event: Some("soc2_document_exported"),
        },
        Writer {
            name: "create an ISMS objective",
            method: Method::POST,
            path: "/api/iso-27001/objectives",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "isms-objective-lock-1",
                    "title": "Quarterly access review completion",
                    "description": "Complete 100% of quarterly access reviews on schedule.",
                    "measurementMethod": "Count completed reviews against scheduled reviews.",
                    "targetOn": "2027-03-31",
                    "ownerMemberId": member,
                })
            },
            event: Some("isms_objective_recorded"),
        },
        Writer {
            name: "update an ISMS objective",
            method: Method::PUT,
            path: "/api/iso-27001/objectives/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "expectedRevision": 1,
                    "title": "Quarterly access review completion",
                    "description": "Complete 100% of quarterly access reviews on schedule.",
                    "measurementMethod": "Count completed reviews against scheduled reviews.",
                    "targetOn": "2027-03-31",
                    "ownerMemberId": member,
                    "status": "met",
                })
            },
            event: Some("isms_objective_recorded"),
        },
        Writer {
            name: "select an ISO 27001 SoA version for an engagement",
            method: Method::PUT,
            path: "/api/audit-engagements/1/iso-27001-soa",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "soaVersionId": "1",
                })
            },
            event: Some("audit_iso27001_soa_selected"),
        },
        Writer {
            name: "remove an ISO 27001 SoA version from an engagement",
            method: Method::DELETE,
            path: "/api/audit-engagements/1/iso-27001-soa",
            body: |_, _| json!({}),
            event: Some("audit_iso27001_soa_removed"),
        },
        Writer {
            name: "select a risk assessment snapshot for an engagement",
            method: Method::POST,
            path: "/api/audit-engagements/1/risk-snapshots",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "snapshotId": "1",
                })
            },
            event: Some("audit_risk_snapshot_selected"),
        },
        Writer {
            name: "remove a risk assessment snapshot from an engagement",
            method: Method::DELETE,
            path: "/api/audit-engagements/1/risk-snapshots/1",
            body: |_, _| json!({}),
            event: Some("audit_risk_snapshot_removed"),
        },
        Writer {
            name: "change audit phase dates",
            method: Method::PUT,
            path: "/api/audit-engagements/1/phases",
            body: |workspace, member| json!({"workspaceId":workspace,"memberId":member,"phases":[]}),
            event: None,
        },
        Writer {
            name: "share the responsibilities with an engagement",
            method: Method::PUT,
            path: "/api/audit-engagements/1/responsibilities",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("audit_responsibilities_selected"),
        },
        Writer {
            name: "stop sharing the responsibilities with an engagement",
            method: Method::DELETE,
            path: "/api/audit-engagements/1/responsibilities",
            body: |_, _| json!({}),
            event: Some("audit_responsibilities_removed"),
        },
        Writer {
            name: "correct a scope entry's first in-scope day",
            method: Method::POST,
            path: "/api/program/scope/1/first-day",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "scope-first-day-lock-1",
                    "periodId": "1",
                    "expectedInScopeFrom": "2026-01-01",
                    "inScopeFrom": "2025-01-01",
                    "reason": "Policy lock test.",
                })
            },
            event: Some("scope_entry_first_day_corrected"),
        },
        Writer {
            name: "accept a data subject request and open system tasks",
            method: Method::POST,
            path: "/api/data-subject-requests/1/accept",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "accept-policy-1",
                })
            },
            event: Some("dsr_updated"),
        },
        Writer {
            name: "reassign a data subject request system task owner",
            method: Method::POST,
            path: "/api/data-subject-requests/1/systems/1/owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "ownerMemberId": member,
                })
            },
            event: Some("dsr_updated"),
        },
        Writer {
            name: "remove an account an erasure kept",
            method: Method::POST,
            path: "/api/data-subject-requests/1/erasure/kept-accounts/remove",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "accountIds": ["listed:1"],
                })
            },
            event: Some("dsr_erasure_executed"),
        },
        Writer {
            name: "assign owners to work queue items in bulk",
            method: Method::POST,
            path: "/api/my-work/bulk/assign-owner",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "my-work-assign-lock-1",
                    "items": [{"kind": "control_review", "id": "1"}],
                    "ownerMemberId": member,
                })
            },
            event: Some("control_revised"),
        },
        Writer {
            name: "hand over a member's owned work",
            method: Method::POST,
            path: "/api/members/handover-leaver/handover",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "member-handover-lock-1",
                    "reason": "Leaving the company",
                    "assignments": [{"kind": "control", "ownerMemberId": member}],
                })
            },
            event: Some("control_revised"),
        },
        Writer {
            name: "move due dates on work queue items in bulk",
            method: Method::POST,
            path: "/api/my-work/bulk/due-date",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "my-work-due-date-lock-1",
                    "items": [{"kind": "control_review", "id": "1"}],
                    "dueOn": "2099-01-01",
                    "reason": "Rescheduled during quarterly review.",
                })
            },
            event: Some("control_revised"),
        },
        Writer {
            name: "import pre-employment screening records",
            method: Method::POST,
            path: "/api/people-joins/screening-imports",
            body: |_, _| {
                json!({
                    "sourceKind": "screening_csv",
                    "sourceName": "Checkr export",
                    "csv": "work_email,status,outcome_category,completed_on\nalice@example.test,completed,clear,2026-01-10\n",
                })
            },
            event: Some(crate::people_joins::SCREENING_IMPORTED),
        },
        Writer {
            name: "import training completion records",
            method: Method::POST,
            path: "/api/people-joins/training-imports",
            body: |_, _| {
                json!({
                    "sourceKind": "knowbe4_csv",
                    "sourceName": "KnowBe4 export",
                    "csv": "work_email,content_name,status,completed_on\nalice@example.test,Security Basics,completed,2026-01-12\n",
                })
            },
            event: Some(crate::people_joins::TRAINING_IMPORTED),
        },
        Writer {
            name: "run people-joins checks",
            method: Method::POST,
            path: "/api/people-joins/runs",
            body: |_, _| json!({}),
            event: Some(crate::people_joins::COLLECTED),
        },
        Writer {
            name: "update a published Trust Center document",
            method: Method::PUT,
            path: "/api/trust-center/documents/missing-doc",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "publicTitle": "Policy lock update",
                })
            },
            event: Some("trust_center_document_updated"),
        },
        Writer {
            name: "publish a policy on the Trust Center",
            method: Method::PUT,
            path: "/api/trust-center/policies/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "revision": 1,
                    "automaticUpdates": false,
                })
            },
            event: Some("trust_center_policy_published"),
        },
        Writer {
            name: "withdraw a policy from the Trust Center",
            method: Method::POST,
            path: "/api/trust-center/policies/1/withdraw",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some("trust_center_policy_withdrawn"),
        },
        Writer {
            name: "check the Trust Center custom domain",
            method: Method::POST,
            path: CUSTOM_DOMAIN_CHECK,
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: Some(TRUST_CENTER_SETTINGS_UPDATED),
        },
        Writer {
            name: "create a HIPAA security risk assessment",
            method: Method::POST,
            path: "/api/hipaa-sra/assessments",
            body: |_, _| json!({ "title": "Policy lock assessment", "requestId": "sra-lock" }),
            event: Some("hipaa_sra_assessment_created"),
        },
        Writer {
            name: "answer a HIPAA safeguard",
            method: Method::PUT,
            path: "/api/hipaa-sra/assessments/1/safeguards/164.308(a)(1)(ii)(A)",
            body: |_, _| json!({ "status": "implemented", "note": "", "expectedUpdatedAt": null }),
            event: None,
        },
        Writer {
            name: "rate a HIPAA threat",
            method: Method::PUT,
            path: "/api/hipaa-sra/assessments/1/threats/ransomware",
            body: |_, _| json!({ "applicable": true, "likelihood": 3, "impact": 4, "note": "", "expectedUpdatedAt": null }),
            event: None,
        },
        Writer {
            name: "link a HIPAA threat to a risk",
            method: Method::PUT,
            path: "/api/hipaa-sra/assessments/1/threats/ransomware/risk",
            body: |_, _| json!({ "riskId": "1" }),
            event: Some("hipaa_sra_risk_linked"),
        },
        Writer {
            name: "complete a HIPAA risk assessment version",
            method: Method::POST,
            path: "/api/hipaa-sra/assessments/1/complete",
            body: |_, _| json!({}),
            event: Some("hipaa_sra_version_completed"),
        },
        Writer {
            name: "start a HIPAA risk assessment version",
            method: Method::POST,
            path: "/api/hipaa-sra/assessments/1/versions",
            body: |_, _| json!({ "requestId": "sra-lock-version" }),
            event: Some("hipaa_sra_version_started"),
        },
    ]
}

/// A router with Slack set up for `workspace` on a local stand-in that answers every call a Slack
/// writer makes. With `hold`, the stand-in stops its first call of that method until the test
/// lets it answer.
async fn slack_router(
    pool: &sqlx::PgPool,
    workspace: &str,
    hold: Option<&str>,
) -> (Router, Option<Hold>) {
    let team = json!({
        "ok": true, "team": "Northwind", "team_id": "T0NORTHWIND",
        "user_id": "U0PRIYA", "user": "priya",
    });
    let replies = vec![
        ("auth.test", 200, team.clone()),
        ("auth.test", 200, team),
        ("users.list", 200, slack_page(Vec::new(), "")),
        ("auth.revoke", 200, json!({"ok": true})),
    ];
    let (slack, hold) = match hold {
        Some(method) => {
            let (slack, hold) = FakeSlack::holding(replies, method).await;
            (slack, Some(hold))
        }
        None => (FakeSlack::start(replies).await, None),
    };
    let app = router(pool, None).layer(Extension(token_file_config(
        workspace,
        SLACK_TOKEN,
        slack.slack,
    )));
    (app, hold)
}

/// Connects the workspace to Slack through the token file, so each Slack writer finds a connection.
async fn connected_to_slack(pool: &sqlx::PgPool, workspace: &str, cookie: &str) {
    let (app, _) = slack_router(pool, workspace, None).await;
    let (status, _) = request_fixture(
        &app,
        cookie,
        Method::POST,
        SLACK_START,
        json!({"intervalHours": 24}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// A Slack writer stopped at its Slack call, past its first guard and before its write.
struct SlackWriter {
    name: &'static str,
    path: &'static str,
    body: Value,
    /// The Slack method the stand-in holds.
    held_call: &'static str,
}

fn slack_writers() -> [SlackWriter; 4] {
    [
        SlackWriter {
            name: "connect Slack",
            path: SLACK_START,
            body: json!({"intervalHours": 24}),
            held_call: "auth.test",
        },
        SlackWriter {
            name: "verify the Slack connection",
            path: "/api/connectors/slack/verify",
            body: json!({}),
            held_call: "auth.test",
        },
        SlackWriter {
            name: "run the Slack tests",
            path: "/api/connectors/slack/run",
            body: json!({}),
            held_call: "auth.test",
        },
        SlackWriter {
            name: "disconnect Slack",
            path: "/api/connectors/slack/disconnect",
            body: json!({}),
            held_call: "auth.revoke",
        },
    ]
}

/// A router with JumpCloud set up for `workspace` on a local stand-in. With `hold`, the stand-in
/// pauses its first request whose path starts with that prefix until the test releases it.
async fn jumpcloud_router(
    pool: &sqlx::PgPool,
    workspace: &str,
    hold: Option<&str>,
) -> (Router, tempfile::TempDir, Option<JumpcloudHold>) {
    let (fake, hold) = match hold {
        Some(prefix) => {
            let (fake, hold) = FakeJumpCloud::holding(prefix).await;
            (fake, Some(hold))
        }
        None => (FakeJumpCloud::start().await, None),
    };
    let (key_dir, key_path) = write_key_file(SYNTHETIC_API_KEY);
    let config = JumpcloudConfig::fixture(
        workspace,
        fake.origin.clone(),
        fake.insights_origin,
        key_path,
    );
    let app = router(pool, None).layer(Extension(config));
    (app, key_dir, hold)
}

/// Connects the workspace to JumpCloud through the synthetic API key file so each writer finds a
/// live connection.
async fn connected_to_jumpcloud(pool: &sqlx::PgPool, workspace: &str, cookie: &str) {
    let (app, _key_dir, _) = jumpcloud_router(pool, workspace, None).await;
    let (status, _) = request_fixture(
        &app,
        cookie,
        Method::POST,
        JUMPCLOUD_CONNECT,
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// A JumpCloud writer stopped at its JumpCloud call, past its first guard and before its write.
struct JumpcloudWriter {
    name: &'static str,
    path: &'static str,
    body: Value,
    /// Path prefix the synthetic JumpCloud stand-in holds.
    held_call: &'static str,
}

fn jumpcloud_writers() -> [JumpcloudWriter; 3] {
    [
        JumpcloudWriter {
            name: "connect JumpCloud",
            path: JUMPCLOUD_CONNECT,
            body: json!({"intervalHours": 24, "enabled": true}),
            held_call: "/api/organizations",
        },
        JumpcloudWriter {
            name: "verify the JumpCloud connection",
            path: "/api/connectors/jumpcloud/verify",
            body: json!({}),
            held_call: "/api/organizations/",
        },
        JumpcloudWriter {
            name: "run the JumpCloud tests",
            path: "/api/connectors/jumpcloud/runs",
            body: json!({}),
            held_call: "/api/organizations/",
        },
    ]
}

/// The issuer of the in-process provider that a connection is saved to.
static PROVIDER_ISSUER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
const CONNECT_PROVIDER: &str = "/api/workspace/sign-in-providers";

fn connect_provider_body(_: &str, _: &str) -> Value {
    json!({
        "kind": "oidc", "label": "Keycloak", "issuer": PROVIDER_ISSUER.get().unwrap(),
        "clientId": "fixture-client", "clientSecret": "synthetic-client-secret-for-test-only",
    })
}

/// A writer stopped after its guard at a table its write needs.
struct HeldWriter {
    name: &'static str,
    path: &'static str,
    body: fn(&str, &str) -> Value,
    /// A table the writer writes after its guard, and that the guard never reads.
    table: &'static str,
    /// Whether the writer reads GitHub's settings first, from a synthetic GitHub that answers
    /// every settings read for a selected repository.
    reads_github_settings: bool,
}

fn held_writers() -> [HeldWriter; 6] {
    [
        HeldWriter {
            name: "freeze connected access review accounts after collection",
            path: "/api/access-reviews",
            body: start_review,
            table: "access_review_accounts",
            reads_github_settings: true,
        },
        HeldWriter {
            name: "add a vendor",
            path: "/api/vendors",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "request-1",
                    "name": "Northwind Hosting", "service": "Synthetic hosted service",
                    "ownerMemberId": member, "dataShared": "personal", "processingRole": "none",
                    "country": "Ireland",
                })
            },
            table: "vendors",
            reads_github_settings: false,
        },
        HeldWriter {
            name: "add a control",
            path: "/api/controls",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "request-1",
                    "title": "Change approval",
                    "objective": "Require independent approval before release.",
                    "scope": "Production releases", "ownerMemberId": member,
                    "applicability": "excluded",
                    "applicabilityRationale": "The system has no production release path.",
                    "nextReviewOn": "2027-03-01",
                })
            },
            table: "program_controls",
            reads_github_settings: false,
        },
        HeldWriter {
            name: "run the GitHub settings tests",
            path: RUN_GITHUB_SETTINGS_TESTS,
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            table: "observations",
            reads_github_settings: true,
        },
        HeldWriter {
            name: "create a vulnerability",
            path: "/api/vulnerabilities",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "vuln-held-1",
                    "source": "manual", "title": "Held lock finding",
                    "severity": "high", "foundAt": "2026-01-10", "ownerMemberId": member,
                })
            },
            table: "vulnerabilities",
            reads_github_settings: false,
        },
        HeldWriter {
            name: "record a restore drill",
            path: "/api/recovery/drills",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace,
                    "memberId": member,
                    "requestId": "drill-held-1",
                    "performedAt": "2026-12-07T09:00:00Z",
                    "sourceBackupDigest": "a".repeat(64),
                    "verifyRecoveryResult": {
                        "database": "current",
                        "transientSignIn": "absent",
                        "privateEvidence": "not_referenced"
                    },
                    "durationSeconds": 30
                })
            },
            table: "restore_drills",
            reads_github_settings: false,
        },
    ]
}

/// Switches the sign-in mode in `change`, which already holds the policy row, and commits.
async fn finish_mode_change(mut change: sqlx::Transaction<'static, sqlx::Postgres>) {
    sqlx::query(
        "UPDATE oidc_session_policy SET fingerprint = $1, generation = generation + 1 WHERE id",
    )
    .bind([9_u8; 32].as_slice())
    .execute(&mut *change)
    .await
    .unwrap();
    sqlx::query("DELETE FROM sessions WHERE authentication_method = 'preview'")
        .execute(&mut *change)
        .await
        .unwrap();
    sqlx::query("DELETE FROM access_codes")
        .execute(&mut *change)
        .await
        .unwrap();
    change.commit().await.unwrap();
}

async fn blocked_by(pool: &sqlx::PgPool, holder: i32) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                        WHERE wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)))",
    )
    .bind(holder)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn template_writers() -> [Writer; 3] {
    [
        Writer {
            name: "create a message template",
            method: Method::POST,
            path: "/api/external-findings/message-templates",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "reply-lock",
                    "title": "Scope", "message": "Confirm the scope.", "revision": 1
                })
            },
            event: Some("finding_template_created"),
        },
        Writer {
            name: "update a message template",
            method: Method::PUT,
            path: "/api/external-findings/message-templates/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "reply-lock",
                    "title": "Scope", "message": "Confirm the scope.", "revision": 1
                })
            },
            event: Some("finding_template_updated"),
        },
        Writer {
            name: "delete a message template",
            method: Method::DELETE,
            path: "/api/external-findings/message-templates/1",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "reply-lock",
                    "title": "Scope", "message": "Confirm the scope.", "revision": 1
                })
            },
            event: Some("finding_template_deleted"),
        },
    ]
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL for a database the test may switch to another sign-in mode"]
async fn writers_hold_the_sign_in_policy_so_no_write_succeeds_under_the_old_mode() {
    let pool = scratch_pool(POLICY_DATABASE).await;
    {
        use crate::api_tokens::tests::{Credentials, HOOKS, send, webhook_input, webhook_writer};
        let (app, workspace, value) = webhook_writer(&pool).await;
        let mut path = HOOKS.to_owned();
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            // Hold the destination write after the token guard. Revocation must be blocked
            // until this write finishes, even when the browser policy is unrelated.
            let mut lock = pool.begin().await.unwrap();
            sqlx::query("LOCK TABLE notification_destinations IN SHARE MODE")
                .execute(&mut *lock)
                .await
                .unwrap();
            let body = match method {
                Method::POST => Some(webhook_input()),
                Method::PUT => Some(json!({"enabled":false})),
                _ => None,
            };
            let current = path.clone();
            let request = send(&app, method, &current, Credentials::Token(&value), body);
            tokio::pin!(request);
            tokio::select! {
                answer=&mut request=>panic!("writer escaped lock: {}",answer.status),
                ()=async {
                    tokio::time::timeout(std::time::Duration::from_secs(10),async {
                        while !sqlx::query_scalar::<_,bool>("SELECT EXISTS (SELECT FROM pg_locks WHERE relation='notification_destinations'::regclass AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))").fetch_one(&mut *lock).await.unwrap(){
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                    }).await.unwrap();
                }=>{}
            }
            let blocked =
                sqlx::query("SELECT id FROM api_tokens WHERE workspace_id=$1 FOR UPDATE NOWAIT")
                    .bind(&workspace)
                    .fetch_all(&pool)
                    .await
                    .unwrap_err();
            assert_eq!(
                blocked.as_database_error().unwrap().code().as_deref(),
                Some("55P03")
            );
            lock.rollback().await.unwrap();
            let result = request.await;
            assert!(result.status.is_success());
            if let Some(id) = result.body["destination"]["id"].as_str() {
                path = format!("{HOOKS}/{id}");
            }
        }
    }
    let base_router = router(&pool, None);
    let (api, source) = github_source().await;
    let mut failures = Vec::new();

    let branding = Writer {
        name: "set workspace branding",
        method: Method::PUT,
        path: "/api/workspace/brand",
        body: |_, _| json!({"productName":"Northwind","brandAccent":"teal"}),
        event: Some("workspace_brand_changed"),
    };
    let areas = Writer {
        name: "set workspace areas",
        method: Method::PUT,
        path: "/api/workspace/areas",
        body: |_, _| json!({"hidden":["governance","privacy"]}),
        event: Some("workspace_areas_changed"),
    };
    let session_length = Writer {
        name: "set how long sessions last",
        method: Method::PUT,
        path: "/api/workspace/session-settings",
        body: |_, _| json!({"idleMinutes":60,"maxMinutes":1440}),
        event: Some("session_settings_changed"),
    };
    let periods = Writer {
        name: "set the workspace's periods",
        method: Method::PUT,
        path: "/api/workspace/periods",
        body: |_, _| {
            json!({"criticalDays":7,"highDays":14,"mediumDays":60,"lowDays":120,
                "proofNoticeDays":60,"auditorAccessMaxDays":90,"apiAccessMaxDays":90})
        },
        event: Some("workspace_periods_changed"),
    };
    let notices = Writer {
        name: "set how long notices are kept",
        method: Method::PUT,
        path: "/api/retention/notices",
        body: |_, _| json!({"retentionDays":180}),
        event: Some("retention_rule_updated"),
    };
    let cookie_consents = Writer {
        name: "set how long cookie choices are kept",
        method: Method::PUT,
        path: "/api/retention/cookie-consents",
        body: |_, _| json!({"retentionDays":180}),
        event: Some("retention_rule_updated"),
    };
    let session_activity = Writer {
        name: "record session activity",
        method: Method::POST,
        path: "/api/session/activity",
        body: |_, _| json!({}),
        event: None,
    };
    // Connecting a provider reads it first, with no transaction open, and writes afterwards:
    // here it is refused at its first guard, and below it is held at its write.
    let provider = crate::oidc_store::tests::OidcIdpFixture::start_for(
        "http://127.0.0.1:3000/api/sign-in/provider/callback",
    )
    .await;
    PROVIDER_ISSUER.get_or_init(|| provider.issuer.clone());
    let connect_provider = Writer {
        name: "connect a sign-in provider",
        method: Method::PUT,
        path: CONNECT_PROVIDER,
        body: connect_provider_body,
        event: Some("sign_in_providers_changed"),
    };
    let sign_in_provider = Writer {
        name: "remove a sign-in provider",
        method: Method::DELETE,
        path: "/api/workspace/sign-in-providers/google",
        body: |_, _| json!({}),
        event: Some("sign_in_providers_changed"),
    };
    // A member's own password: every change to it is a write under the sign-in mode it was
    // admitted in, so none of them lands once the server signs in another way.
    let own_password = [
        (
            "start a password",
            Method::POST,
            "/api/account/password",
            (|_, _| json!({"password":"a long phrase nobody else types"})) as fn(&str, &str) -> Value,
            None,
        ),
        (
            "confirm a password",
            Method::POST,
            "/api/account/password/confirm",
            |_, _| json!({"code":"000000"}),
            Some("password_set"),
        ),
        (
            "change a password",
            Method::PUT,
            "/api/account/password",
            |_, _| json!({"currentPassword":"a long phrase nobody else types","newPassword":"another phrase for the same door"}),
            Some("password_changed"),
        ),
        (
            "remove a password",
            Method::POST,
            "/api/account/password/remove",
            |_, _| json!({"currentPassword":"a long phrase nobody else types"}),
            Some("password_removed"),
        ),
        (
            "replace recovery codes",
            Method::POST,
            "/api/account/recovery-codes",
            |_, _| json!({"currentPassword":"a long phrase nobody else types"}),
            Some("recovery_codes_replaced"),
        ),
        (
            "start a passkey",
            Method::POST,
            "/api/account/passkeys",
            |_, _| json!({}),
            None,
        ),
        (
            "confirm a passkey",
            Method::POST,
            "/api/account/passkeys/confirm",
            |_, _| json!({"name":"Laptop","credential":{}}),
            Some("passkey_added"),
        ),
        (
            "remove a passkey",
            Method::POST,
            "/api/account/passkeys/remove",
            |_, _| json!({"id":"00000000000000000000000000000000"}),
            Some("passkey_removed"),
        ),
    ]
    .map(|(name, method, path, body, event)| Writer {
        name,
        method,
        path,
        body,
        event,
    });
    for writer in writers()
        .into_iter()
        .chain(template_writers())
        .chain([
            branding,
            areas,
            session_length,
            periods,
            notices,
            cookie_consents,
            session_activity,
            connect_provider,
            sign_in_provider,
        ])
        .chain(own_password)
    {
        // Every writer starts from a signed-in operator in preview mode, the old mode.
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (workspace, member, cookie) = signed_in_operator(&pool, &base_router).await;
        let (_jumpcloud_key_dir, app) = if writer.path == "/api/workspace-exports" {
            let mut state = super::harness::app_state(&pool, None);
            state.access.multi_workspace = true;
            (None, crate::app(state, std::path::Path::new("unused")))
        } else if writer.path.starts_with(SLACK_ROUTES) {
            connected_to_slack(&pool, &workspace, &cookie).await;
            (None, slack_router(&pool, &workspace, None).await.0)
        } else if writer.path.starts_with(JUMPCLOUD_ROUTES) {
            if writer.path != JUMPCLOUD_CONNECT {
                connected_to_jumpcloud(&pool, &workspace, &cookie).await;
            }
            let (app, key_dir, _) = jumpcloud_router(&pool, &workspace, None).await;
            (Some(key_dir), app)
        } else {
            (
                None,
                router(&pool, Some(github_connection(&workspace, &api))),
            )
        };
        if writer.path == GITHUB_RETROSPECTIVE_APPROVALS {
            waiting_emergency_change(&pool, &workspace, &member).await;
            // The change's own author cannot approve it, and an unmarked change needs no approval.
            for (field, value, status, error) in [
                (
                    "approverLogin",
                    json!("author"),
                    StatusCode::BAD_REQUEST,
                    "self_approval_not_allowed",
                ),
                (
                    "pullRequest",
                    json!(FIXTURE_PULL_REQUEST),
                    StatusCode::CONFLICT,
                    "invalid_retrospective_approval",
                ),
                (
                    "repositoryId",
                    json!("988"),
                    StatusCode::CONFLICT,
                    "connector_repository_not_selected",
                ),
            ] {
                let mut refused = (writer.body)(&workspace, &member);
                refused[field] = value;
                let answer = post_fixture(&app, &cookie, writer.path, refused).await;
                assert_eq!(
                    (answer.0, answer.1["error"].as_str()),
                    (status, Some(error))
                );
            }
            let stored: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM github_retrospective_approvals WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(stored, 0);
        }

        let scope = match writer.path {
            "/api/v1/embed-links" | "/api/v1/embed-links/redeem" | "/api/embed/finish" => {
                Some("embed_sign_in")
            }
            "/api/v1/policies" => Some("write_policies"),
            "/api/v1/frameworks/aicpa-soc2" => Some("manage_frameworks"),
            _ => None,
        };
        let credential = if let Some(scope) = scope {
            let token = open_compliance_core::api_tokens::mint().unwrap();
            sqlx::query("INSERT INTO api_tokens(workspace_id,public_id,secret_digest,name,scopes,
                created_by_member_id,expires_at,request_id)
                VALUES($1,$2,$3,'Policy writer',ARRAY[$5::text],$4,now()+interval '1 day','policy-lock')")
                .bind(&workspace).bind(&token.public_id).bind(&token.secret_digest).bind(&member).bind(scope)
                .execute(&pool).await.unwrap();
            Some(token.value)
        } else {
            None
        };
        let mut input = (writer.body)(&workspace, &member);
        let mut finish = None;
        if scope == Some("embed_sign_in") {
            use crate::api_tokens::tests::{Credentials, send};
            let origin = "https://portal.example.org";
            sqlx::query("UPDATE workspaces SET frame_origins=ARRAY[$2::text] WHERE id=$1")
                .bind(&workspace)
                .bind(origin)
                .execute(&pool)
                .await
                .unwrap();
            if writer.path != "/api/v1/embed-links" {
                let query = format!("workspace={workspace}&origin={origin}");
                let browser = send(
                    &app,
                    Method::GET,
                    &format!("/api/embed/start?{query}"),
                    Credentials::None,
                    None,
                )
                .await;
                let challenge = browser
                    .text
                    .split("data-challenge=\"")
                    .nth(1)
                    .unwrap()
                    .split('"')
                    .next()
                    .unwrap();
                let token = Credentials::Token(credential.as_deref().unwrap());
                let link = send(
                    &app,
                    Method::POST,
                    "/api/v1/embed-links",
                    token,
                    Some(json!({"memberId":member,"origin":origin,"challenge":challenge})),
                )
                .await;
                assert_eq!(link.status, StatusCode::OK);
                if writer.path == "/api/embed/finish" {
                    let redeemed = send(
                        &app,
                        Method::POST,
                        "/api/v1/embed-links/redeem",
                        token,
                        Some(link.body),
                    )
                    .await;
                    assert_eq!(redeemed.status, StatusCode::NO_CONTENT);
                    let proof = browser.headers[axum::http::header::SET_COOKIE]
                        .to_str()
                        .unwrap()
                        .split(';')
                        .next()
                        .unwrap()
                        .to_owned();
                    finish = Some((format!("/api/embed/finish?{query}"), proof));
                } else {
                    input = link.body;
                }
            }
        }
        // Model the sign-in mode change: it locks the policy row before it changes it.
        let mut change = pool.begin().await.unwrap();
        let change_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *change)
            .await
            .unwrap();
        sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
            .fetch_one(&mut *change)
            .await
            .unwrap();

        let request = tokio::spawn({
            let (app, cookie, body, method) =
                (app.clone(), cookie.clone(), input, writer.method.clone());
            async move {
                if let Some((path, proof)) = finish {
                    use crate::api_tokens::tests::{Credentials, send};
                    let answer =
                        send(&app, method, &path, Credentials::Session(&proof), None).await;
                    assert!(!answer.headers.contains_key(axum::http::header::SET_COOKIE));
                    (answer.status, answer.body)
                } else if let Some(value) = credential {
                    use crate::api_tokens::tests::{Credentials, send_with_key};
                    let answer = send_with_key(
                        &app,
                        method,
                        writer.path,
                        Credentials::Token(&value),
                        Some(body),
                        Some("policy-lock"),
                    )
                    .await;
                    (answer.status, answer.body)
                } else {
                    request_fixture(&app, &cookie, method, writer.path, body).await
                }
            }
        });
        let waiting = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if request.is_finished() {
                    return false;
                }
                if blocked_by(&pool, change_pid).await {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
        })
        .await
        .unwrap_or(false);
        if !waiting {
            failures.push(format!(
                "{}: did not wait for the sign-in mode change in progress",
                writer.name
            ));
        }

        finish_mode_change(change).await;

        let (status, _) = request.await.unwrap();
        let expected = if scope == Some("embed_sign_in") {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::UNAUTHORIZED
        };
        if status != expected {
            failures.push(format!(
                "{}: answered {status} instead of refusing once the mode changed",
                writer.name
            ));
        }
        if let Some(kind) = writer.event {
            let written: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2",
            )
            .bind(&workspace)
            .bind(kind)
            .fetch_one(&pool)
            .await
            .unwrap();
            if written != 0 {
                failures.push(format!(
                    "{}: recorded {written} {kind} event(s)",
                    writer.name
                ));
            }
        }
    }

    // The other ordering: a writer past its guard holds the policy row until it commits, so a
    // mode change that starts during the write waits for the writer's own transaction.
    // Connecting a provider asks the provider between its first guard and its write; it is
    // held at the table it writes, so the hold proves its write transaction takes the policy.
    let connect_held = HeldWriter {
        name: "connect a sign-in provider",
        path: CONNECT_PROVIDER,
        body: connect_provider_body,
        table: "workspace_sign_in_providers",
        reads_github_settings: false,
    };
    for (writer, method) in held_writers()
        .into_iter()
        .map(|writer| (writer, Method::POST))
        .chain([(connect_held, Method::PUT)])
    {
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (workspace, member, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
        let (app, settings_source) = if writer.reads_github_settings {
            let (connection, server) =
                crate::github_tests::tests::settings_connection(&pool, &workspace).await;
            (router(&pool, Some(connection)), Some(server))
        } else {
            (router(&pool, None), None)
        };

        let mut hold = pool.begin().await.unwrap();
        let hold_pid = backend(&mut hold).await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "LOCK TABLE {} IN ACCESS EXCLUSIVE MODE",
            writer.table
        )))
        .execute(&mut *hold)
        .await
        .unwrap();
        let request = tokio::spawn({
            let (app, cookie, body) = (
                app.clone(),
                cookie.clone(),
                (writer.body)(&workspace, &member),
            );
            async move {
                request_fixture_response(&app, &cookie, method, writer.path, body)
                    .await
                    .status()
            }
        });
        let Some(writer_pid) = waiting_for(&pool, hold_pid, &request).await else {
            failures.push(format!("{}: did not reach its write", writer.name));
            hold.rollback().await.unwrap();
            request.await.unwrap();
            if let Some(server) = &settings_source {
                server.abort();
            }
            continue;
        };

        let change = tokio::spawn({
            let pool = pool.clone();
            async move {
                let mut change = pool.begin().await.unwrap();
                sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                    .fetch_one(&mut *change)
                    .await
                    .unwrap();
                finish_mode_change(change).await;
            }
        });
        if waiting_for(&pool, writer_pid, &change).await.is_none() {
            failures.push(format!(
                "{}: a sign-in mode change did not wait for the write in progress",
                writer.name
            ));
        }
        hold.rollback().await.unwrap();
        request.await.unwrap();
        change.await.unwrap();
        if let Some(server) = &settings_source {
            server.abort();
        }
    }

    // A Slack write calls Slack between its first guard and its write. A sign-in mode change in
    // that gap is caught when the write opens its own transaction.
    for writer in slack_writers() {
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (workspace, _, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
        connected_to_slack(&pool, &workspace, &cookie).await;
        let (app, hold) = slack_router(&pool, &workspace, Some(writer.held_call)).await;
        let hold = hold.unwrap();
        let request = tokio::spawn({
            let (app, cookie, body) = (app.clone(), cookie.clone(), writer.body.clone());
            async move { request_fixture(&app, &cookie, Method::POST, writer.path, body).await }
        });
        if tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
            .await
            .is_err()
        {
            failures.push(format!("{}: did not reach its Slack call", writer.name));
            hold.release.notify_one();
            request.await.unwrap();
            continue;
        }
        let mut change = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
            .fetch_one(&mut *change)
            .await
            .unwrap();
        finish_mode_change(change).await;
        hold.release.notify_one();
        let (status, _) = request.await.unwrap();
        if status != StatusCode::UNAUTHORIZED {
            failures.push(format!(
                "{}: answered {status} instead of refusing once the mode changed during its Slack call",
                writer.name
            ));
        }
    }

    // JumpCloud writes that call JumpCloud between their first guard and their write re-check the
    // session inside their recording transaction with `access::require_same_member`.
    for writer in jumpcloud_writers() {
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (workspace, _, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
        if writer.path != JUMPCLOUD_CONNECT {
            connected_to_jumpcloud(&pool, &workspace, &cookie).await;
        }
        let (app, _key_dir, hold) =
            jumpcloud_router(&pool, &workspace, Some(writer.held_call)).await;
        let hold = hold.unwrap();
        let request = tokio::spawn({
            let (app, cookie, body) = (app.clone(), cookie.clone(), writer.body.clone());
            async move { request_fixture(&app, &cookie, Method::POST, writer.path, body).await }
        });
        if tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
            .await
            .is_err()
        {
            failures.push(format!("{}: did not reach its JumpCloud call", writer.name));
            hold.release.notify_one();
            request.await.unwrap();
            continue;
        }
        let mut change = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
            .fetch_one(&mut *change)
            .await
            .unwrap();
        finish_mode_change(change).await;
        hold.release.notify_one();
        let (status, _) = request.await.unwrap();
        if status != StatusCode::UNAUTHORIZED {
            failures.push(format!(
                "{}: answered {status} instead of refusing once the mode changed during its JumpCloud call",
                writer.name
            ));
        }
    }

    // Platform connectors (Render, DigitalOcean, MongoDB Atlas) call their upstream APIs
    // outside any database transaction during connect, verify, and runs. A sign-in mode change
    // while that upstream call is in flight must be caught when the post-HTTP write transaction
    // calls `require_same_member`.
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::Notify;

        #[derive(Clone)]
        struct Gate {
            armed: Arc<AtomicBool>,
            reached: Arc<Notify>,
            release: Arc<Notify>,
        }

        impl Gate {
            fn new() -> Self {
                Self {
                    armed: Arc::new(AtomicBool::new(false)),
                    reached: Arc::new(Notify::new()),
                    release: Arc::new(Notify::new()),
                }
            }

            async fn maybe_pause(&self) {
                if self.armed.swap(false, Ordering::SeqCst) {
                    self.reached.notify_one();
                    self.release.notified().await;
                }
            }
        }

        async fn start_mock(handler: axum::Router) -> (url::Url, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move { axum::serve(listener, handler).await.unwrap() });
            (url::Url::parse(&format!("http://{addr}")).unwrap(), task)
        }

        let dir = tempfile::tempdir().unwrap();
        let render_token = dir.path().join("render-token");
        let do_token = dir.path().join("do-token");
        let atlas_secret = dir.path().join("atlas-secret");
        std::fs::write(&render_token, "rnd_lock_token\n").unwrap();
        std::fs::write(&do_token, "dop_v1_lock_token\n").unwrap();
        std::fs::write(&atlas_secret, "atlas-lock-secret\n").unwrap();

        let render_gate = Gate::new();
        let (render_origin, render_srv) = {
            let gate = render_gate.clone();
            start_mock(
                axum::Router::new().fallback(move |req: axum::extract::Request| {
                    let gate = gate.clone();
                    async move {
                        gate.maybe_pause().await;
                        match req.uri().path() {
                            "/v1/owners" => axum::Json(json!([{
                                "cursor": "cur-1",
                                "owner": {
                                    "id": "tea-lock-1",
                                    "name": "Lock Team",
                                    "type": "team"
                                }
                            }]))
                            .into_response(),
                            "/v1/owners/tea-lock-1" => axum::Json(json!({
                                "id": "tea-lock-1",
                                "name": "Lock Team",
                                "type": "team"
                            }))
                            .into_response(),
                            _ => axum::Json(json!([])).into_response(),
                        }
                    }
                }),
            )
            .await
        };

        let do_gate = Gate::new();
        let (do_origin, do_srv) = {
            let gate = do_gate.clone();
            start_mock(
                axum::Router::new().fallback(move |req: axum::extract::Request| {
                    let gate = gate.clone();
                    async move {
                        gate.maybe_pause().await;
                        match req.uri().path() {
                            "/v2/account" => axum::Json(json!({
                                "account": {
                                    "uuid": "acc-lock-1",
                                    "email": "ops@example.test",
                                    "status": "active",
                                    "team": { "uuid": "team-lock-1", "name": "Lock Team" }
                                }
                            }))
                            .into_response(),
                            "/v2/firewalls" => {
                                axum::Json(json!({ "firewalls": [] })).into_response()
                            }
                            _ => (
                                StatusCode::FORBIDDEN,
                                axum::Json(
                                    json!({ "id": "forbidden", "message": "scope missing" }),
                                ),
                            )
                                .into_response(),
                        }
                    }
                }),
            )
            .await
        };

        let atlas_gate = Gate::new();
        let (atlas_origin, atlas_srv) = {
            let gate = atlas_gate.clone();
            start_mock(
                axum::Router::new().fallback(move |req: axum::extract::Request| {
                    let gate = gate.clone();
                    async move {
                        gate.maybe_pause().await;
                        match req.uri().path() {
                            "/api/oauth/token" => axum::Json(json!({
                                "access_token": "bearer-lock-token",
                                "token_type": "Bearer",
                                "expires_in": 3600
                            }))
                            .into_response(),
                            "/api/atlas/v2/orgs/507f1f77bcf86cd799439011" => axum::Json(json!({
                                "id": "507f1f77bcf86cd799439011",
                                "name": "Lock Atlas Org"
                            }))
                            .into_response(),
                            _ => (
                                StatusCode::FORBIDDEN,
                                axum::Json(json!({ "detail": "forbidden" })),
                            )
                                .into_response(),
                        }
                    }
                }),
            )
            .await
        };

        let platform_cases = [
            (
                "render",
                "/api/connectors/render/connect",
                false,
                Some("render_connected"),
                &render_gate,
            ),
            (
                "render",
                "/api/connectors/render/verify",
                true,
                None,
                &render_gate,
            ),
            (
                "render",
                "/api/connectors/render/runs",
                true,
                Some("render_collected"),
                &render_gate,
            ),
            (
                "digitalocean",
                "/api/connectors/digitalocean/connect",
                false,
                Some("digitalocean_connected"),
                &do_gate,
            ),
            (
                "digitalocean",
                "/api/connectors/digitalocean/verify",
                true,
                None,
                &do_gate,
            ),
            (
                "digitalocean",
                "/api/connectors/digitalocean/runs",
                true,
                Some("digitalocean_collected"),
                &do_gate,
            ),
            (
                "mongodb_atlas",
                "/api/connectors/mongodb-atlas/connect",
                false,
                Some("mongodb_atlas_connected"),
                &atlas_gate,
            ),
            (
                "mongodb_atlas",
                "/api/connectors/mongodb-atlas/verify",
                true,
                None,
                &atlas_gate,
            ),
            (
                "mongodb_atlas",
                "/api/connectors/mongodb-atlas/runs",
                true,
                Some("mongodb_atlas_collected"),
                &atlas_gate,
            ),
        ];

        for (provider, path, pre_connect, event, gate) in platform_cases {
            crate::oidc_store::activate_policy(&pool, None, true)
                .await
                .unwrap();
            let (workspace, _, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
            let app = router(&pool, None)
                .layer(Extension(crate::render_connector::Config::fixture(
                    &workspace,
                    render_origin.clone(),
                    render_token.clone(),
                    None,
                    None,
                )))
                .layer(Extension(crate::digitalocean_connector::Config::fixture(
                    &workspace,
                    do_origin.clone(),
                    do_token.clone(),
                )))
                .layer(Extension(crate::mongodb_atlas_connector::Config::fixture(
                    &workspace,
                    atlas_origin.clone(),
                    Some("507f1f77bcf86cd799439011"),
                    Some("sa-lock-client"),
                    atlas_secret.clone(),
                )));

            if pre_connect {
                let connect_path = match provider {
                    "render" => "/api/connectors/render/connect",
                    "digitalocean" => "/api/connectors/digitalocean/connect",
                    "mongodb_atlas" => "/api/connectors/mongodb-atlas/connect",
                    _ => unreachable!(),
                };
                let status =
                    request_fixture_response(&app, &cookie, Method::POST, connect_path, json!({}))
                        .await
                        .status();
                assert_eq!(status, StatusCode::OK, "pre-connect {provider}");
            }

            gate.armed.store(true, Ordering::SeqCst);
            let request = tokio::spawn({
                let (app, cookie) = (app.clone(), cookie.clone());
                async move {
                    request_fixture_response(&app, &cookie, Method::POST, path, json!({}))
                        .await
                        .status()
                }
            });
            if tokio::time::timeout(Duration::from_secs(5), gate.reached.notified())
                .await
                .is_err()
            {
                failures.push(format!("{path}: did not reach upstream HTTP call"));
                gate.armed.store(false, Ordering::SeqCst);
                gate.release.notify_one();
                request.await.unwrap();
                continue;
            }

            let mut change = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                .fetch_one(&mut *change)
                .await
                .unwrap();
            finish_mode_change(change).await;
            gate.release.notify_one();

            let status = request.await.unwrap();
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!(
                    "{path}: answered {status} instead of 401 when sign-in mode changed during upstream call"
                ));
            }
            if let Some(kind) = event {
                let written: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2",
                )
                .bind(&workspace)
                .bind(kind)
                .fetch_one(&pool)
                .await
                .unwrap();
                if written != 0 {
                    failures.push(format!(
                        "{path}: recorded {written} {kind} event(s) after sign-in mode changed"
                    ));
                }
            }
        }

        render_srv.abort();
        do_srv.abort();
        atlas_srv.abort();
    }

    // Platform migration upload (POST /api/migrations with raw .tar.gz body) holds the sign-in
    // policy lock in both orderings: before the mode change finishes and throughout its write.
    {
        let backup_gz = crate::platform_migration::test_support::gzip_bytes(
            &serde_json::to_vec(&json!([
                {
                    "model": "core.folder",
                    "pk": "10000000-0000-4000-8000-000000000010",
                    "fields": { "name": "Policy Lock Fixture" }
                },
                {
                    "model": "core.appliedcontrol",
                    "pk": "40000000-0000-4000-8000-000000000010",
                    "fields": {
                        "ref_id": "PL-01",
                        "name": "Policy lock check control",
                        "description": "Synthetic control for writer policy lock verification.",
                        "status": "active",
                        "folder": "10000000-0000-4000-8000-000000000010"
                    }
                }
            ]))
            .unwrap(),
        );
        let archive = crate::platform_migration::test_support::build_tar_gz(&[(
            "backup.json.gz",
            &backup_gz,
        )]);

        // Ordering 1: mode change holds policy row first -> migration waits and is refused 401.
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (workspace, member, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
        let app = router(&pool, None);
        let mut change = pool.begin().await.unwrap();
        let change_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *change)
            .await
            .unwrap();
        sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
            .fetch_one(&mut *change)
            .await
            .unwrap();
        let uri = format!(
            "/api/migrations?workspaceId={workspace}&memberId={member}&requestId=mig-lock-1&sourcePlatform=ciso_assistant"
        );
        let request = tokio::spawn({
            let (app, cookie, archive) = (app.clone(), cookie.clone(), archive.clone());
            async move {
                app.oneshot(
                    Request::post(uri)
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, cookie)
                        .header(header::CONTENT_TYPE, "application/gzip")
                        .body(Body::from(archive))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        });
        let waiting = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if request.is_finished() {
                    return false;
                }
                if blocked_by(&pool, change_pid).await {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
        })
        .await
        .unwrap_or(false);
        if !waiting {
            failures.push(
                "run a platform migration: did not wait for the sign-in mode change in progress"
                    .to_owned(),
            );
        }
        finish_mode_change(change).await;
        let status = request.await.unwrap();
        if status != StatusCode::UNAUTHORIZED {
            failures.push(format!(
                "run a platform migration: answered {status} instead of refusing once the mode changed"
            ));
        }
        let written: i64 =
            sqlx::query_scalar("SELECT count(*) FROM migration_imports WHERE workspace_id = $1")
                .bind(&workspace)
                .fetch_one(&pool)
                .await
                .unwrap();
        if written != 0 {
            failures.push(format!(
                "run a platform migration: persisted {written} migration_imports row(s) after mode change"
            ));
        }

        // Ordering 2: migration holds policy lock through its write -> mode change waits for it.
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (workspace, member, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
        let app = router(&pool, None);
        let mut hold = pool.begin().await.unwrap();
        let hold_pid = backend(&mut hold).await;
        sqlx::query("LOCK TABLE migration_imports IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *hold)
            .await
            .unwrap();
        let uri = format!(
            "/api/migrations?workspaceId={workspace}&memberId={member}&requestId=mig-lock-2&sourcePlatform=ciso_assistant"
        );
        let request = tokio::spawn({
            let (app, cookie, archive) = (app.clone(), cookie.clone(), archive);
            async move {
                app.oneshot(
                    Request::post(uri)
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, cookie)
                        .header(header::CONTENT_TYPE, "application/gzip")
                        .body(Body::from(archive))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        });
        if let Some(writer_pid) = waiting_for(&pool, hold_pid, &request).await {
            let change = tokio::spawn({
                let pool = pool.clone();
                async move {
                    let mut change = pool.begin().await.unwrap();
                    sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                        .fetch_one(&mut *change)
                        .await
                        .unwrap();
                    finish_mode_change(change).await;
                }
            });
            if waiting_for(&pool, writer_pid, &change).await.is_none() {
                failures.push(
                    "run a platform migration: a sign-in mode change did not wait for the write in progress"
                        .to_owned(),
                );
            }
            hold.rollback().await.unwrap();
            request.await.unwrap();
            change.await.unwrap();
        } else {
            failures.push("run a platform migration: did not reach its write".to_owned());
            hold.rollback().await.unwrap();
            request.await.unwrap();
        }
    }

    // Full Prowler scan import (POST /api/prowler-imports) is a two-phase writer: Phase 1 calls
    // access::current_member and drops its transaction before streaming/parsing the raw JSON-OCSF
    // body, then Phase 2 opens the write transaction and calls access::require_same_member.
    // Prove both (1) a sign-in mode change during body streaming is refused with 401 and writes
    // zero scan or audit event rows, and (2) once inside its write transaction it holds the
    // sign-in policy lock until the write finishes.
    {
        let prowler_account = "111122223333";
        let observed_epoch: i64 =
            sqlx::query_scalar("SELECT (extract(epoch FROM statement_timestamp())::bigint - 3600)")
                .fetch_one(&pool)
                .await
                .unwrap();
        let valid_report_bytes = serde_json::to_vec(&json!([{
            "class_uid": 2004,
            "type_uid": 200401,
            "category_uid": 2,
            "activity_id": 1,
            "status": "New",
            "status_id": 1,
            "status_code": "PASS",
            "time": observed_epoch,
            "cloud": {
                "provider": "aws",
                "region": "us-east-1",
                "account": { "uid": prowler_account },
            },
            "metadata": {
                "version": "1.5.0",
                "profiles": ["cloud", "datetime"],
                "event_code": "s3_account_level_public_access_blocks",
                "product": {
                    "uid": "prowler",
                    "version": "5.54.0",
                },
            },
            "finding_info": {
                "uid": format!(
                    "prowler-aws-s3_account_level_public_access_blocks-{prowler_account}-us-east-1-1"
                ),
                "title": "S3 account level public access blocks",
            },
            "resources": [{
                "uid": format!("arn:aws:s3:us-east-1:{prowler_account}:account"),
                "region": "us-east-1",
                "type": "AwsS3AccountPublicAccessBlock",
                "group": { "name": "s3" },
            }],
        }]))
        .unwrap();

        let store_dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(store_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let prowler_state = crate::AppState {
            pool: pool.clone(),
            evidence_store: Some(EvidenceStore::open(store_dir.path().to_path_buf()).unwrap()),
            access: crate::access::AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let prowler_app = crate::app(prowler_state, Path::new("unused"));

        // Ordering 1 (mid-gap): sign-in mode changes after Phase 1 admission while body streams ->
        // Phase 2 require_same_member refuses with 401 and persists zero scans or audit events.
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (workspace, _member, cookie) = signed_in_operator(&pool, &prowler_app).await;
        let (settings_status, _) = request_fixture(
            &prowler_app,
            &cookie,
            Method::PUT,
            "/api/prowler-imports/settings",
            json!({ "awsAccountId": prowler_account }),
        )
        .await;
        assert_eq!(settings_status, StatusCode::OK);

        let body_started = Arc::new(tokio::sync::Notify::new());
        let release_body = Arc::new(tokio::sync::Notify::new());
        let request = tokio::spawn({
            let app = prowler_app.clone();
            let cookie = cookie.clone();
            let report_bytes = valid_report_bytes.clone();
            let body_started = Arc::clone(&body_started);
            let release_body = Arc::clone(&release_body);
            async move {
                let body_stream = futures_util::stream::once(async move {
                    body_started.notify_one();
                    release_body.notified().await;
                    Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(report_bytes))
                });
                app.oneshot(
                    Request::post("/api/prowler-imports?fileName=policy-lock.ocsf.json")
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, cookie)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from_stream(body_stream))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        });

        let reached_body = tokio::time::timeout(Duration::from_secs(5), body_started.notified())
            .await
            .is_ok();
        if !reached_body {
            failures.push(
                "import a Prowler scan: did not reach body streaming after phase-1 admission"
                    .to_owned(),
            );
            release_body.notify_one();
            request.await.unwrap();
        } else {
            let mut change = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                .fetch_one(&mut *change)
                .await
                .unwrap();
            finish_mode_change(change).await;
            release_body.notify_one();

            let status = request.await.unwrap();
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!(
                    "import a Prowler scan: answered {status} instead of refusing after mid-gap mode change"
                ));
            }
            let scan_rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM prowler_scan_imports WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
            if scan_rows != 0 {
                failures.push(format!(
                    "import a Prowler scan: persisted {scan_rows} prowler_scan_imports row(s) after mid-gap mode change"
                ));
            }
            let event_rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM access_events
                 WHERE workspace_id = $1 AND kind = 'prowler_scan_imported'",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
            if event_rows != 0 {
                failures.push(format!(
                    "import a Prowler scan: recorded {event_rows} prowler_scan_imported event(s) after mid-gap mode change"
                ));
            }
        }

        // Ordering 2 (held write): import holds policy lock through its write -> mode change waits.
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (_workspace, _member, cookie) = signed_in_operator(&pool, &prowler_app).await;
        let (settings_status, _) = request_fixture(
            &prowler_app,
            &cookie,
            Method::PUT,
            "/api/prowler-imports/settings",
            json!({ "awsAccountId": prowler_account }),
        )
        .await;
        assert_eq!(settings_status, StatusCode::OK);

        let mut hold = pool.begin().await.unwrap();
        let hold_pid = backend(&mut hold).await;
        sqlx::query("LOCK TABLE prowler_scan_imports IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *hold)
            .await
            .unwrap();
        let request = tokio::spawn({
            let app = prowler_app.clone();
            let cookie = cookie.clone();
            let report_bytes = valid_report_bytes;
            async move {
                app.oneshot(
                    Request::post("/api/prowler-imports?fileName=policy-lock-held.ocsf.json")
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, cookie)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(report_bytes))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        });
        if let Some(writer_pid) = waiting_for(&pool, hold_pid, &request).await {
            let change = tokio::spawn({
                let pool = pool.clone();
                async move {
                    let mut change = pool.begin().await.unwrap();
                    sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                        .fetch_one(&mut *change)
                        .await
                        .unwrap();
                    finish_mode_change(change).await;
                }
            });
            if waiting_for(&pool, writer_pid, &change).await.is_none() {
                failures.push(
                    "import a Prowler scan: a sign-in mode change did not wait for the write in progress"
                        .to_owned(),
                );
            }
            hold.rollback().await.unwrap();
            let status = request.await.unwrap();
            if status != StatusCode::CREATED {
                failures.push(format!(
                    "import a Prowler scan: held-write check answered {status} instead of 201 Created"
                ));
            }
            change.await.unwrap();
        } else {
            failures.push("import a Prowler scan: did not reach its write".to_owned());
            hold.rollback().await.unwrap();
            request.await.unwrap();
        }
    }

    // Staged migration upload chunk append (PUT /api/migrations/uploads/{id}/chunks) and delete
    // (DELETE /api/migrations/uploads/{id}) hold the sign-in policy lock before changing state.
    {
        for (label, method, is_delete) in [
            ("append a migration upload chunk", Method::PUT, false),
            ("delete a migration upload session", Method::DELETE, true),
        ] {
            crate::oidc_store::activate_policy(&pool, None, true)
                .await
                .unwrap();
            let (workspace, _member, cookie) =
                signed_in_operator(&pool, &router(&pool, None)).await;
            let app = router(&pool, None);
            let (create_status, create_body) = request_fixture(
                &app,
                &cookie,
                Method::POST,
                "/api/migrations/uploads",
                json!({"sourcePlatform": "ciso_assistant", "fileName": "chunk-lock.tar.gz"}),
            )
            .await;
            assert_eq!(create_status, StatusCode::CREATED);
            let upload_id = create_body["uploadId"].as_str().unwrap().to_owned();

            let mut change = pool.begin().await.unwrap();
            let change_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *change)
                .await
                .unwrap();
            sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                .fetch_one(&mut *change)
                .await
                .unwrap();

            let uri = if is_delete {
                format!("/api/migrations/uploads/{upload_id}")
            } else {
                format!("/api/migrations/uploads/{upload_id}/chunks?offset=0")
            };
            let request = tokio::spawn({
                let (app, cookie) = (app.clone(), cookie.clone());
                async move {
                    let mut req = Request::builder()
                        .method(method)
                        .uri(uri)
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, cookie);
                    let body = if is_delete {
                        Body::empty()
                    } else {
                        req = req.header(header::CONTENT_TYPE, "application/octet-stream");
                        Body::from(b"chunk-bytes".to_vec())
                    };
                    app.oneshot(req.body(body).unwrap()).await.unwrap().status()
                }
            });
            let waiting = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if request.is_finished() {
                        return false;
                    }
                    if blocked_by(&pool, change_pid).await {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(3)).await;
                }
            })
            .await
            .unwrap_or(false);
            if !waiting {
                failures.push(format!(
                    "{label}: did not wait for the sign-in mode change in progress"
                ));
            }
            finish_mode_change(change).await;
            let status = request.await.unwrap();
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!(
                    "{label}: answered {status} instead of refusing once the mode changed"
                ));
            }
            let (total_bytes, remaining): (Option<i64>, i64) = sqlx::query_as(
                "SELECT max(total_bytes), count(*) FROM migration_upload_sessions
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&workspace)
            .bind(&upload_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            if remaining != 1 || total_bytes != Some(0) {
                failures.push(format!(
                    "{label}: mutated migration_upload_sessions after mode change (remaining={remaining}, total_bytes={total_bytes:?})"
                ));
            }
        }
    }

    source.abort();
    verify_code_host_held_network_writers(&pool, &mut failures).await;
    verify_custom_domain_check_held_on_dns(&pool, &mut failures).await;
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Answers the custom domain's proof with the value the settings asked for, and holds the first
/// read until the test releases it.
struct HeldDns {
    proof_name: String,
    proof: String,
    armed: std::sync::atomic::AtomicBool,
    reached: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl DnsResolver for HeldDns {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        Box::pin(async move {
            if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                self.reached.notify_one();
                self.release.notified().await;
            }
            if name == self.proof_name {
                Ok(Answer::texts(&[self.proof.as_str()]))
            } else {
                Ok(Answer::none())
            }
        })
    }

    fn dnssec<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Dnssec> {
        Box::pin(async { Dnssec::NotDeterminable })
    }

    fn describe(&self) -> &str {
        "held"
    }
}

/// Selects the fixture repository and sets both emergency change settings.
async fn waiting_emergency_change(pool: &sqlx::PgPool, workspace: &str, member: &str) {
    sqlx::query(
        "INSERT INTO github_repositories
             (workspace_id, installation_id, repository_id, full_name, accessible, decision,
              decided_name, decided_at)
         VALUES ($1, 2, $2::text::numeric, 'example/app', true, 'selected', 'example/app', now())",
    )
    .bind(workspace)
    .bind(FIXTURE_REPOSITORY_ID.to_string())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
         VALUES ($1, $2, 'emergency_label', $4, $3),
                ($1, $2, 'retrospective_approval_days', $5, $3)",
    )
    .bind(workspace)
    .bind(crate::connector_contract::github::RULE.id)
    .bind(member)
    .bind(json!({"kind": "label", "label": "emergency"}))
    .bind(json!({"kind": "days", "days": 5}))
    .execute(pool)
    .await
    .unwrap();
}

async fn settings_events(pool: &sqlx::PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2")
        .bind(workspace)
        .bind(TRUST_CENTER_SETTINGS_UPDATED)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The Trust Center custom domain check reads DNS between `current_member` and its write. A
/// sign-in mode change during that read is caught by `require_same_member` in the write
/// transaction: the check answers 401 and records nothing of the proof it found.
async fn verify_custom_domain_check_held_on_dns(pool: &sqlx::PgPool, failures: &mut Vec<String>) {
    const NAME: &str = "check the Trust Center custom domain";
    crate::oidc_store::activate_policy(pool, None, true)
        .await
        .unwrap();
    let (workspace, member, cookie) = signed_in_operator(pool, &router(pool, None)).await;
    let saved = request_fixture_response(
        &router(pool, None),
        &cookie,
        Method::PUT,
        "/api/trust-center/settings",
        json!({
            "workspaceId": workspace, "memberId": member, "subprocessorsEnabled": false,
            "expectedUpdatedAt": null,
            "customDomain": format!("trust-{}.example.test", &workspace[..12]),
        }),
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK, "{NAME}: set the domain");
    let saved: Value =
        serde_json::from_slice(&to_bytes(saved.into_body(), usize::MAX).await.unwrap()).unwrap();
    let domain = &saved["settings"]["customDomain"];
    let dns = Arc::new(HeldDns {
        proof_name: domain["verificationName"].as_str().unwrap().to_owned(),
        proof: domain["verificationValue"].as_str().unwrap().to_owned(),
        armed: std::sync::atomic::AtomicBool::new(true),
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    let resolver: Arc<dyn DnsResolver> = dns.clone();
    let app = router(pool, None).layer(Extension(resolver));
    let events_before = settings_events(pool, &workspace).await;

    let request = tokio::spawn({
        let (app, cookie) = (app.clone(), cookie.clone());
        let body = json!({"workspaceId": workspace, "memberId": member});
        async move {
            request_fixture_response(&app, &cookie, Method::POST, CUSTOM_DOMAIN_CHECK, body)
                .await
                .status()
        }
    });
    if tokio::time::timeout(Duration::from_secs(5), dns.reached.notified())
        .await
        .is_err()
    {
        failures.push(format!("{NAME}: did not reach its DNS read"));
        dns.release.notify_one();
        let _ = request.await;
        return;
    }
    let mut change = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
        .fetch_one(&mut *change)
        .await
        .unwrap();
    finish_mode_change(change).await;
    dns.release.notify_one();

    let status = request.await.unwrap();
    if status != StatusCode::UNAUTHORIZED {
        failures.push(format!(
            "{NAME}: answered {status} instead of refusing once the mode changed during its DNS read"
        ));
    }
    let (checked, verified): (bool, bool) = sqlx::query_as(
        "SELECT custom_domain_checked_at IS NOT NULL, custom_domain_verified_at IS NOT NULL
         FROM trust_center_settings WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    if checked || verified {
        failures.push(format!(
            "{NAME}: recorded the check after the mode changed (checked {checked}, verified {verified})"
        ));
    }
    let events_after = settings_events(pool, &workspace).await;
    if events_after != events_before {
        failures.push(format!(
            "{NAME}: recorded {} {TRUST_CENTER_SETTINGS_UPDATED} event(s) after the mode changed",
            events_after - events_before
        ));
    }
}

struct CodeHostHold {
    reached: std::sync::Arc<tokio::sync::Notify>,
    release: std::sync::Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CodeHostHold {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_holding_http(
    hold_path: Option<&'static str>,
    responder: fn(&str) -> String,
) -> (String, CodeHostHold) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let reached = std::sync::Arc::new(tokio::sync::Notify::new());
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let hold_fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let r = std::sync::Arc::clone(&reached);
    let rel = std::sync::Arc::clone(&release);
    let fired = std::sync::Arc::clone(&hold_fired);
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let r = std::sync::Arc::clone(&r);
            let rel = std::sync::Arc::clone(&rel);
            let fired = std::sync::Arc::clone(&fired);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                if let Some(needle) = hold_path
                    && path.contains(needle)
                    && !fired.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    r.notify_one();
                    rel.notified().await;
                }
                let body = responder(path);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    (
        format!("http://{addr}"),
        CodeHostHold {
            reached,
            release,
            task,
        },
    )
}

async fn start_holding_tls_gitlab(
    hold_path: Option<&'static str>,
) -> (String, String, CodeHostHold) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let mut leaf_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
        .unwrap();

    let server_config =
        rustls::ServerConfig::builder_with_provider(open_compliance_core::tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
            )
            .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let reached = std::sync::Arc::new(tokio::sync::Notify::new());
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let hold_fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let r = std::sync::Arc::clone(&reached);
    let rel = std::sync::Arc::clone(&release);
    let fired = std::sync::Arc::clone(&hold_fired);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let r = std::sync::Arc::clone(&r);
            let rel = std::sync::Arc::clone(&rel);
            let fired = std::sync::Arc::clone(&fired);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                if let Some(needle) = hold_path
                    && path.contains(needle)
                    && !fired.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    r.notify_one();
                    rel.notified().await;
                }
                let body = gitlab_mock_body(path);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(reply.as_bytes()).await;
            });
        }
    });
    (
        format!("https://{addr}"),
        ca_pem,
        CodeHostHold {
            reached,
            release,
            task,
        },
    )
}

fn ado_mock_body(path: &str) -> String {
    if path.contains("_apis/projects") {
        json!({
            "count": 1,
            "value": [{"id": "proj-1", "name": "Core", "visibility": "private", "state": "wellFormed"}]
        })
        .to_string()
    } else {
        json!({"count": 0, "value": []}).to_string()
    }
}

fn bitbucket_mock_body(path: &str) -> String {
    if path.starts_with("/2.0/workspaces/northwind")
        && !path.contains("/members")
        && !path.contains("/permissions")
    {
        json!({"slug": "northwind", "name": "Northwind", "uuid": "{ws-1}"}).to_string()
    } else {
        json!({"values": []}).to_string()
    }
}

fn gitlab_mock_body(path: &str) -> String {
    if path.contains("/personal_access_tokens/self") {
        json!({
            "id": 1,
            "name": "gl-lock",
            "revoked": false,
            "active": true,
            "scopes": ["read_api"],
            "expires_at": "2027-01-01"
        })
        .to_string()
    } else if path.contains("/projects/101/approvals") {
        json!({
            "reset_approvals_on_push": true,
            "merge_requests_author_approval": false,
            "merge_requests_disable_committers_approval": true
        })
        .to_string()
    } else if path.contains("/projects/101/protected_branches") {
        json!([{"name": "main"}]).to_string()
    } else if path.contains("/projects/101/approval_rules")
        || path.contains("/projects/101/merge_requests")
    {
        json!([]).to_string()
    } else if path.contains("/projects/101") {
        json!({"id": 101, "path_with_namespace": "northwind/api", "default_branch": "main"})
            .to_string()
    } else {
        json!([{"id": 101, "path_with_namespace": "northwind/api", "default_branch": "main"}])
            .to_string()
    }
}

/// Held-network writers across Azure DevOps, Bitbucket Cloud, and GitLab: each handler reads
/// `current_member` before calling the upstream provider, and must re-check `require_same_member`
/// inside its write transaction so a sign-in mode change during the HTTP call aborts with 401
/// without writing any rows or events.
async fn verify_code_host_held_network_writers(pool: &sqlx::PgPool, failures: &mut Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let ado_pat = dir.path().join("ado-pat");
    let bb_tok = dir.path().join("bb-tok");
    let gl_tok = dir.path().join("gl-tok");
    std::fs::write(&ado_pat, "ado-lock-pat\n").unwrap();
    std::fs::write(&bb_tok, "bb-lock-token\n").unwrap();
    std::fs::write(&gl_tok, "glpat-lock-token\n").unwrap();
    let policy = crate::access::AccessPolicy::new(ORIGIN, false, false).unwrap();
    let enc = || {
        Ok(Some(
            open_compliance_core::server_secret::EncryptionSecret::from_bytes(&[7u8; 32]),
        ))
    };
    let find = |entries: &[(&str, &str)]| {
        let owned: Vec<(String, String)> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| {
            owned
                .iter()
                .find_map(|(k, v)| (k == key).then(|| v.clone()))
        }
    };

    // 1. Azure DevOps POST /connect (held on _apis/projects)
    {
        crate::oidc_store::activate_policy(pool, None, true)
            .await
            .unwrap();
        let (workspace, _, cookie) = signed_in_operator(pool, &router(pool, None)).await;
        let ado_entries = [
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", workspace.as_str()),
            (
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                ado_pat.to_str().unwrap(),
            ),
        ];
        let cfg = crate::azure_devops::Config::load_with(&policy, true, &find(&ado_entries), enc)
            .unwrap()
            .unwrap();
        let app = router(pool, None).layer(Extension(cfg));
        let (base_url, hold) = start_holding_http(Some("_apis/projects"), ado_mock_body).await;
        let request = tokio::spawn({
            let (app, cookie) = (app.clone(), cookie.clone());
            async move {
                request_fixture(
                    &app,
                    &cookie,
                    Method::POST,
                    "/api/connectors/azure-devops/connect",
                    json!({"organization": "northwind", "apiBaseUrl": base_url}),
                )
                .await
            }
        });
        if tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
            .await
            .is_err()
        {
            failures.push("connect Azure DevOps: did not reach upstream HTTP call".to_owned());
            hold.release.notify_one();
            let _ = request.await;
        } else {
            let mut change = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                .fetch_one(&mut *change)
                .await
                .unwrap();
            finish_mode_change(change).await;
            hold.release.notify_one();
            let (status, _) = request.await.unwrap();
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!(
                    "connect Azure DevOps: answered {status} instead of 401 after mode change during HTTP"
                ));
            }
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM azure_devops_connections WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(pool)
            .await
            .unwrap();
            if count != 0 {
                failures.push(format!(
                    "connect Azure DevOps: persisted {count} connection row(s) after mode change"
                ));
            }
        }
    }

    // 2. Bitbucket POST /connect (held on /2.0/workspaces/northwind)
    {
        crate::oidc_store::activate_policy(pool, None, true)
            .await
            .unwrap();
        let (workspace, _, cookie) = signed_in_operator(pool, &router(pool, None)).await;
        let bb_entries = [
            ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", workspace.as_str()),
            (
                "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
                bb_tok.to_str().unwrap(),
            ),
        ];
        let cfg = crate::bitbucket::Config::load_with(&policy, true, &find(&bb_entries), enc)
            .unwrap()
            .unwrap();
        let app = router(pool, None).layer(Extension(cfg));
        let (base_url, hold) =
            start_holding_http(Some("/2.0/workspaces/northwind"), bitbucket_mock_body).await;
        let request = tokio::spawn({
            let (app, cookie) = (app.clone(), cookie.clone());
            async move {
                request_fixture(
                    &app,
                    &cookie,
                    Method::POST,
                    "/api/connectors/bitbucket/connect",
                    json!({"bbWorkspace": "northwind", "apiBaseUrl": base_url}),
                )
                .await
            }
        });
        if tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
            .await
            .is_err()
        {
            failures.push("connect Bitbucket: did not reach upstream HTTP call".to_owned());
            hold.release.notify_one();
            let _ = request.await;
        } else {
            let mut change = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                .fetch_one(&mut *change)
                .await
                .unwrap();
            finish_mode_change(change).await;
            hold.release.notify_one();
            let (status, _) = request.await.unwrap();
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!(
                    "connect Bitbucket: answered {status} instead of 401 after mode change during HTTP"
                ));
            }
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM bitbucket_connections WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(pool)
            .await
            .unwrap();
            if count != 0 {
                failures.push(format!(
                    "connect Bitbucket: persisted {count} connection row(s) after mode change"
                ));
            }
        }
    }

    // 3. Bitbucket POST /runs (held on /2.0/repositories/northwind)
    {
        crate::oidc_store::activate_policy(pool, None, true)
            .await
            .unwrap();
        let (workspace, _, cookie) = signed_in_operator(pool, &router(pool, None)).await;
        let bb_entries = [
            ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", workspace.as_str()),
            (
                "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
                bb_tok.to_str().unwrap(),
            ),
        ];
        let cfg = crate::bitbucket::Config::load_with(&policy, true, &find(&bb_entries), enc)
            .unwrap()
            .unwrap();
        let app = router(pool, None).layer(Extension(cfg));
        let (base_url, hold) = start_holding_http(
            Some("/2.0/workspaces/northwind/members"),
            bitbucket_mock_body,
        )
        .await;
        let (connect_status, _) = request_fixture(
            &app,
            &cookie,
            Method::POST,
            "/api/connectors/bitbucket/connect",
            json!({"bbWorkspace": "northwind", "apiBaseUrl": base_url}),
        )
        .await;
        if connect_status != StatusCode::OK {
            failures.push(format!(
                "run Bitbucket: setup connect answered {connect_status}"
            ));
        } else {
            let request = tokio::spawn({
                let (app, cookie) = (app.clone(), cookie.clone());
                async move {
                    request_fixture(
                        &app,
                        &cookie,
                        Method::POST,
                        "/api/connectors/bitbucket/runs",
                        json!({}),
                    )
                    .await
                }
            });
            if tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
                .await
                .is_err()
            {
                failures.push("run Bitbucket: did not reach upstream HTTP call".to_owned());
                hold.release.notify_one();
                let _ = request.await;
            } else {
                let mut change = pool.begin().await.unwrap();
                sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                    .fetch_one(&mut *change)
                    .await
                    .unwrap();
                finish_mode_change(change).await;
                hold.release.notify_one();
                let (status, _) = request.await.unwrap();
                if status != StatusCode::UNAUTHORIZED {
                    failures.push(format!(
                        "run Bitbucket: answered {status} instead of 401 after mode change during HTTP"
                    ));
                }
                let count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM bitbucket_runs WHERE workspace_id = $1",
                )
                .bind(&workspace)
                .fetch_one(pool)
                .await
                .unwrap();
                if count != 0 {
                    failures.push(format!(
                        "run Bitbucket: persisted {count} run row(s) after mode change"
                    ));
                }
            }
        }
    }

    // 4. GitLab POST /connect (held on /personal_access_tokens/self)
    {
        crate::oidc_store::activate_policy(pool, None, true)
            .await
            .unwrap();
        let (workspace, _, cookie) = signed_in_operator(pool, &router(pool, None)).await;
        let gl_entries = [
            ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", workspace.as_str()),
            (
                "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
                gl_tok.to_str().unwrap(),
            ),
        ];
        let cfg = crate::gitlab::Config::load_with(&policy, true, &find(&gl_entries), enc)
            .unwrap()
            .unwrap();
        let app = router(pool, None).layer(Extension(cfg));
        let (base_url, ca_pem, hold) =
            start_holding_tls_gitlab(Some("/personal_access_tokens/self")).await;
        let request = tokio::spawn({
            let (app, cookie) = (app.clone(), cookie.clone());
            async move {
                request_fixture(
                    &app,
                    &cookie,
                    Method::POST,
                    "/api/connectors/gitlab/connect",
                    json!({"baseUrl": base_url, "caCertPem": ca_pem}),
                )
                .await
            }
        });
        if tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
            .await
            .is_err()
        {
            failures.push("connect GitLab: did not reach upstream HTTPS call".to_owned());
            hold.release.notify_one();
            let _ = request.await;
        } else {
            let mut change = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                .fetch_one(&mut *change)
                .await
                .unwrap();
            finish_mode_change(change).await;
            hold.release.notify_one();
            let (status, _) = request.await.unwrap();
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!(
                    "connect GitLab: answered {status} instead of 401 after mode change during HTTPS"
                ));
            }
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM gitlab_connections WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(pool)
            .await
            .unwrap();
            if count != 0 {
                failures.push(format!(
                    "connect GitLab: persisted {count} connection row(s) after mode change"
                ));
            }
        }
    }

    // 5. GitLab POST /projects/101 (held on /projects/101)
    {
        crate::oidc_store::activate_policy(pool, None, true)
            .await
            .unwrap();
        let (workspace, _, cookie) = signed_in_operator(pool, &router(pool, None)).await;
        let gl_entries = [
            ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", workspace.as_str()),
            (
                "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
                gl_tok.to_str().unwrap(),
            ),
        ];
        let cfg = crate::gitlab::Config::load_with(&policy, true, &find(&gl_entries), enc)
            .unwrap()
            .unwrap();
        let app = router(pool, None).layer(Extension(cfg));
        let (base_url, ca_pem, hold) = start_holding_tls_gitlab(Some("/projects/101")).await;
        let (connect_status, _) = request_fixture(
            &app,
            &cookie,
            Method::POST,
            "/api/connectors/gitlab/connect",
            json!({"baseUrl": base_url, "caCertPem": ca_pem}),
        )
        .await;
        if connect_status != StatusCode::OK {
            failures.push(format!(
                "decide GitLab project: setup connect answered {connect_status}"
            ));
        } else {
            let request = tokio::spawn({
                let (app, cookie) = (app.clone(), cookie.clone());
                async move {
                    request_fixture(
                        &app,
                        &cookie,
                        Method::POST,
                        "/api/connectors/gitlab/projects/101",
                        json!({"decision": "selected"}),
                    )
                    .await
                }
            });
            if tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
                .await
                .is_err()
            {
                failures
                    .push("decide GitLab project: did not reach upstream HTTPS call".to_owned());
                hold.release.notify_one();
                let _ = request.await;
            } else {
                let mut change = pool.begin().await.unwrap();
                sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                    .fetch_one(&mut *change)
                    .await
                    .unwrap();
                finish_mode_change(change).await;
                hold.release.notify_one();
                let (status, _) = request.await.unwrap();
                if status != StatusCode::UNAUTHORIZED {
                    failures.push(format!(
                        "decide GitLab project: answered {status} instead of 401 after mode change during HTTPS"
                    ));
                }
                let events: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM access_events
                     WHERE workspace_id = $1 AND kind = 'gitlab_project_decided'",
                )
                .bind(&workspace)
                .fetch_one(pool)
                .await
                .unwrap();
                if events != 0 {
                    failures.push(format!(
                        "decide GitLab project: recorded {events} gitlab_project_decided event(s)"
                    ));
                }
            }
        }
    }

    // 6. GitLab POST /runs (held on /projects/101/approvals after project 101 is selected)
    {
        crate::oidc_store::activate_policy(pool, None, true)
            .await
            .unwrap();
        let (workspace, _, cookie) = signed_in_operator(pool, &router(pool, None)).await;
        let gl_entries = [
            ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", workspace.as_str()),
            (
                "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
                gl_tok.to_str().unwrap(),
            ),
        ];
        let cfg = crate::gitlab::Config::load_with(&policy, true, &find(&gl_entries), enc)
            .unwrap()
            .unwrap();
        let app = router(pool, None).layer(Extension(cfg));
        let (base_url, ca_pem, hold) =
            start_holding_tls_gitlab(Some("/projects/101/approvals")).await;
        let (connect_status, _) = request_fixture(
            &app,
            &cookie,
            Method::POST,
            "/api/connectors/gitlab/connect",
            json!({"baseUrl": base_url, "caCertPem": ca_pem}),
        )
        .await;
        let (decide_status, _) = request_fixture(
            &app,
            &cookie,
            Method::POST,
            "/api/connectors/gitlab/projects/101",
            json!({"decision": "selected"}),
        )
        .await;
        if connect_status != StatusCode::OK || decide_status != StatusCode::OK {
            failures.push(format!(
                "run GitLab: setup connect={connect_status} decide={decide_status}"
            ));
        } else {
            let request = tokio::spawn({
                let (app, cookie) = (app.clone(), cookie.clone());
                async move {
                    request_fixture(
                        &app,
                        &cookie,
                        Method::POST,
                        "/api/connectors/gitlab/runs",
                        json!({}),
                    )
                    .await
                }
            });
            if tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
                .await
                .is_err()
            {
                failures.push("run GitLab: did not reach upstream HTTPS call".to_owned());
                hold.release.notify_one();
                let _ = request.await;
            } else {
                let mut change = pool.begin().await.unwrap();
                sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                    .fetch_one(&mut *change)
                    .await
                    .unwrap();
                finish_mode_change(change).await;
                hold.release.notify_one();
                let (status, _) = request.await.unwrap();
                if status != StatusCode::UNAUTHORIZED {
                    failures.push(format!(
                        "run GitLab: answered {status} instead of 401 after mode change during HTTPS"
                    ));
                }
                let count: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM gitlab_runs WHERE workspace_id = $1")
                        .bind(&workspace)
                        .fetch_one(pool)
                        .await
                        .unwrap();
                if count != 0 {
                    failures.push(format!(
                        "run GitLab: persisted {count} run row(s) after mode change"
                    ));
                }
            }
        }
    }
}
