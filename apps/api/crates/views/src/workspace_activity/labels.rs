//! Canonical catalog of `access_events.kind` values, read/"viewed" classification, and plain-English
//! action labels shared by workspace activity filtering and CSV/JSON exports.

/// Read/"viewed" event kinds hidden by default on workspace activity and shown through the read
/// filter (`reads=include` or `reads=only`).
pub const VIEWED_EVENT_KINDS: &[&str] = &[
    "api_token_records_read",
    "api_token_status_read",
    "api_token_webhooks_read",
    "ai_assistant_read",
    "ai_drafting_settings_read",
    "evidence_read",
    "review_read",
    "external_finding_read",
    "audit_engagement_read",
    "audit_check_read",
    "audit_report_read",
    "audit_feedback_read",
    "audit_manual_evidence_read",
    "audit_applicability_statement_read",
    "audit_vendor_read",
    "audit_vendor_revisions_read",
    "audit_vendor_comments_read",
    "audit_dsr_read",
    "audit_incident_read",
    "audit_processing_export_read",
    "audit_internal_audit_read",
    "audit_management_review_read",
    "audit_nonconformity_read",
    "policy_signature_viewed",
    "audit_policy_read",
    "audit_policy_roster_read",
    "audit_iso27001_soa_read",
    "audit_risk_snapshot_read",
    "audit_responsibilities_read",
    "audit_population_read",
    "audit_request_attachment_read",
];

/// Every `access_events.kind` admitted on main paired with its plain-English label.
pub const EVENT_LABELS: &[(&str, &str)] = &[
    ("linear_sync", "Task synced from Linear"),
    ("asana_sync", "Task synced from Asana"),
    ("linear_conflict", "Linear sync conflict"),
    ("asana_conflict", "Asana sync conflict"),
    ("slack_conflict", "Slack sync conflict"),
    ("slack_completed", "Task completed in Slack"),
    ("slack_acknowledged", "Policy acknowledged in Slack"),
    ("access_issued", "Access granted"),
    ("access_revoked", "Access revoked"),
    ("break_glass_sign_in", "Signed in with break-glass access"),
    ("saml_settings_changed", "Changed SAML settings"),
    ("signed_in", "Signed in"),
    ("signed_out", "Signed out"),
    ("oidc_identity_linked", "Identity linked"),
    ("sign_in_throttled", "Sign-in attempts throttled"),
    (
        "oidc_policy_invalidated",
        "Sign-in sessions ended by identity provider policy change",
    ),
    ("example_role_switched", "Example role switched"),
    ("member_added", "Member added"),
    ("member_role_changed", "Member role changed"),
    ("custom_role_created", "Custom role created"),
    ("custom_role_deleted", "Custom role deleted"),
    ("custom_role_assigned", "Custom role assigned"),
    ("custom_role_removed", "Custom role removed"),
    ("finding_template_created", "Message template created"),
    ("finding_template_updated", "Message template updated"),
    ("finding_template_deleted", "Message template deleted"),
    ("member_language_changed", "Account language changed"),
    ("member_name_changed", "Member changed their name"),
    ("workspace_language_changed", "Workspace language changed"),
    ("workspace_name_changed", "Workspace name changed"),
    ("workspace_website_changed", "Workspace website changed"),
    ("workspace_brand_changed", "Workspace branding changed"),
    ("workspace_logo_changed", "Workspace logo changed"),
    ("frame_origins_changed", "Allowed frame origins changed"),
    ("embed_link_issued", "Embedded sign-in link issued"),
    ("embed_link_redeemed", "Embedded sign-in link redeemed"),
    ("embed_link_refused", "Embedded sign-in refused"),
    ("service_request_refused", "Service account request refused"),
    ("service_grant_added", "Service account grant added"),
    ("service_grant_revoked", "Service account grant revoked"),
    (
        "service_rotation_replayed",
        "Service account rotation response recovered",
    ),
    ("platform_workspace_created", "Workspace created"),
    ("platform_workspace_suspended", "Workspace suspended"),
    ("platform_workspace_resumed", "Workspace resumed"),
    ("platform_workspace_deleted", "Workspace deleted"),
    (
        "platform_service_account_created",
        "First service account created",
    ),
    ("platform_request_refused", "Platform request refused"),
    ("service_token_rotated", "Service account token rotated"),
    (
        "service_token_limited",
        "Service account rate limit reached",
    ),
    ("api_token_created", "API token created"),
    ("scim_sync", "SCIM directory change"),
    ("scim_contact_changed", "SCIM contact email changed"),
    ("scim_mapping_changed", "SCIM group mapping changed"),
    (
        "api_token_record_written",
        "Record changed with an API token",
    ),
    ("api_token_revoked", "API token revoked"),
    (
        "api_token_webhooks_changed",
        "Webhooks changed with an API token",
    ),
    ("api_token_webhooks_read", "Webhooks read with an API token"),
    ("api_token_refused", "API token refused"),
    (
        "api_token_records_read",
        "Records requested with an API token",
    ),
    (
        "api_token_evidence_requested",
        "Evidence submission requested with an API token",
    ),
    (
        "api_token_connector_requested",
        "Connector run requested with an API token",
    ),
    (
        "api_token_handoff_requested",
        "Audit handoff requested with an API token",
    ),
    ("api_token_status_read", "Status read with an API token"),
    ("ai_assistant_read", "Read by an AI assistant"),
    ("ai_assistant_write", "Changed by an AI assistant"),
    ("ai_assistant_write_refused", "AI assistant change refused"),
    ("ai_drafting_settings_read", "AI drafting settings viewed"),
    ("ai_drafting_settings_saved", "AI drafting settings saved"),
    (
        "ai_drafting_test_requested",
        "AI drafting connection test requested",
    ),
    ("ai_policy_draft_requested", "Policy draft requested"),
    (
        "ai_answer_requested",
        "Security answer suggestion requested",
    ),
    (
        "ai_assistant_access_changed",
        "AI assistant access turned on or off",
    ),
    (
        "api_token_result_pushed",
        "Self-reported result pushed with an API token",
    ),
    (
        "api_token_change_recorded",
        "Change record pushed with an API token",
    ),
    ("evidence_read", "Evidence viewed"),
    ("evidence_exported", "Evidence exported"),
    ("review_read", "Check review viewed"),
    ("review_disposition_recorded", "Review disposition recorded"),
    ("review_follow_up_opened", "Review follow-up opened"),
    (
        "review_follow_up_responded",
        "Review follow-up response recorded",
    ),
    ("review_follow_up_resolved", "Review follow-up resolved"),
    ("check_draft_generated", "Follow-up draft generated"),
    ("check_draft_edited", "Follow-up draft edited"),
    ("check_draft_approved", "Follow-up draft approved"),
    ("check_draft_dismissed", "Follow-up draft dismissed"),
    ("check_exception_proposed", "Check exception proposed"),
    ("check_exception_approved", "Check exception approved"),
    ("check_exception_rejected", "Check exception rejected"),
    ("check_exception_withdrawn", "Check exception withdrawn"),
    (
        "check_exception_retest_linked",
        "Verified exception retest linked",
    ),
    ("external_finding_read", "External finding viewed"),
    ("external_finding_created", "External finding created"),
    ("external_finding_updated", "External finding edited"),
    ("external_report_recorded", "External report recorded"),
    (
        "external_report_file_downloaded",
        "External report file downloaded",
    ),
    ("audit_engagement_read", "Audit engagement viewed"),
    ("audit_phase_dates_changed", "Audit phase dates changed"),
    ("audit_engagement_created", "Audit engagement created"),
    ("audit_engagement_revoked", "Audit engagement revoked"),
    (
        "audit_engagement_assurance_set",
        "Audit type and scope stated",
    ),
    (
        "audit_engagement_evidence_added",
        "Evidence added to an audit engagement",
    ),
    (
        "audit_reviewer_invited",
        "Reviewer invited to an audit engagement",
    ),
    (
        "audit_reviewer_removed",
        "Reviewer removed from an audit engagement",
    ),
    (
        "audit_engagement_released",
        "Audit engagement released to the audit team",
    ),
    ("audit_access_extended", "Audit team access extended"),
    ("audit_engagement_completed", "Audit engagement completed"),
    ("audit_engagement_reopened", "Audit engagement reopened"),
    ("audit_check_read", "Pinned check viewed"),
    ("audit_report_read", "Pinned external report viewed"),
    ("audit_feedback_read", "Audit feedback viewed"),
    ("audit_feedback_recorded", "Audit feedback recorded"),
    ("audit_handoff_exported", "Audit handoff exported"),
    (
        "audit_manual_evidence_read",
        "Pinned manual evidence viewed",
    ),
    (
        "audit_applicability_statement_read",
        "Pinned statement viewed",
    ),
    (
        "audit_github_window_sample_pinned",
        "Audit collection window pinned",
    ),
    ("audit_vendor_read", "Vendor viewed"),
    ("audit_vendor_revisions_read", "Vendor history viewed"),
    ("audit_vendor_comments_read", "Vendor comments viewed"),
    ("handoff_signing_key_created", "Handoff signing key created"),
    ("handoff_signing_key_rotated", "Handoff signing key rotated"),
    ("control_created", "Control created"),
    ("control_revised", "Control revised"),
    ("control_retired", "Control retired"),
    (
        "control_scope_unlinked",
        "Scope assignment removed from control",
    ),
    ("control_evidence_attached", "Evidence linked to control"),
    (
        "control_manual_evidence_recorded",
        "Manual evidence recorded for control",
    ),
    (
        "control_evidence_requested",
        "Evidence requested for control",
    ),
    (
        "control_evidence_submitted",
        "Evidence submitted for control",
    ),
    (
        "control_evidence_submission_reviewed",
        "Control evidence submission reviewed",
    ),
    (
        "control_evidence_request_reassigned",
        "Evidence request reassigned",
    ),
    (
        "control_evidence_request_due_date_changed",
        "Evidence request due date changed",
    ),
    ("applicability_statement_exported", "Statement exported"),
    ("policy_revision_recorded", "Policy revision recorded"),
    ("policy_approver_added", "Policy approver added"),
    ("policy_approver_removed", "Policy approver removed"),
    ("policy_signatory_added", "Policy signatory added"),
    ("policy_signatory_removed", "Policy signatory removed"),
    ("policy_approval_recorded", "Policy approval recorded"),
    ("policy_signature_viewed", "Policy viewed for signing"),
    ("signature_requested", "Signatures requested"),
    ("signature_confirmed", "Document signed"),
    ("signature_refused", "Signature refused"),
    ("signature_cancelled", "Signature request cancelled"),
    ("signature_completed", "Signed PDF sealed"),
    ("signature_downloaded", "Signature request file downloaded"),
    ("policy_revision_signed", "Policy revision signed"),
    ("policy_revision_reviewed", "Policy revision reviewed"),
    ("policy_revision_published", "Policy revision published"),
    (
        "policy_acknowledgement_assigned",
        "Policy acknowledgement assigned",
    ),
    ("policy_acknowledged", "Policy acknowledged"),
    (
        "policy_distribution_settings_updated",
        "Policy distribution settings updated",
    ),
    (
        "policy_distribution_round_created",
        "Policy distribution round created",
    ),
    (
        "policy_acknowledgement_reassigned",
        "Policy acknowledgement reassigned",
    ),
    (
        "policy_acknowledgement_reminded",
        "Policy acknowledgement reminder sent",
    ),
    (
        "policy_audience_group_updated",
        "Policy audience group updated",
    ),
    (
        "policy_directory_exclusion_recorded",
        "Policy directory exclusion recorded",
    ),
    ("audit_policy_read", "Pinned policy viewed"),
    ("audit_policy_roster_read", "Pinned policy roster viewed"),
    ("audit_policy_access_denied", "Audit policy access refused"),
    ("policy_control_linked", "Policy linked to a control"),
    ("policy_control_unlinked", "Policy unlinked from a control"),
    (
        "policy_control_link_restored",
        "Policy link to a control restored",
    ),
    ("policy_owner_changed", "Policy owner changed"),
    ("framework_draft_saved", "Custom framework draft saved"),
    (
        "framework_draft_discarded",
        "Custom framework draft discarded",
    ),
    (
        "framework_edition_published",
        "Custom framework edition published",
    ),
    (
        "framework_requirement_mapped",
        "Framework requirement mapped to a control",
    ),
    (
        "framework_requirement_unmapped",
        "Framework requirement unmapped from a control",
    ),
    ("document_uploaded", "Document uploaded"),
    ("document_downloaded", "Document downloaded"),
    ("document_access_denied", "Document access refused"),
    ("custom_rule_created", "Custom rule defined"),
    ("custom_rule_revised", "Custom rule edited"),
    ("custom_rule_retired", "Custom rule retired"),
    ("test_setting_changed", "Test setting changed"),
    ("risk_acceptance_proposed", "Risk acceptance proposed"),
    ("risk_acceptance_approved", "Risk acceptance approved"),
    ("risk_acceptance_rejected", "Risk acceptance rejected"),
    ("risk_acceptance_withdrawn", "Risk acceptance withdrawn"),
    ("risk_revised", "Risk revised"),
    ("risk_closed", "Risk closed"),
    ("risk_reopened", "Risk reopened"),
    ("record_comment_added", "Comment added"),
    ("record_comment_edited", "Comment edited"),
    ("record_comment_deleted", "Comment deleted"),
    ("record_comment_thread_resolved", "Comment thread resolved"),
    ("record_comment_thread_reopened", "Comment thread reopened"),
    (
        "remediation_closed_without_proof",
        "Remediation closed without proof",
    ),
    (
        "installation_identity_confirmed",
        "Installation identity confirmed",
    ),
    ("restore_drill_recorded", "Restore drill recorded"),
    (
        "trust_center_document_published",
        "Trust Center document published",
    ),
    (
        "trust_center_document_updated",
        "Trust Center document updated",
    ),
    (
        "trust_center_document_withdrawn",
        "Trust Center document withdrawn",
    ),
    (
        "trust_center_update_published",
        "Trust Center update published",
    ),
    (
        "trust_center_settings_updated",
        "Trust Center settings updated",
    ),
    (
        "trust_center_access_approved",
        "Trust Center access request approved",
    ),
    (
        "trust_center_access_declined",
        "Trust Center access request declined",
    ),
    ("trust_center_access_revoked", "Trust Center access revoked"),
    (
        "trust_center_access_link_reissued",
        "Trust Center access link reissued",
    ),
    ("connector_settings_saved", "Connector settings saved"),
    ("connector_turned_off", "Connector turned off"),
    ("connector_turned_on", "Connector turned on"),
    ("cookie_banner_published", "Cookie banner published"),
    ("gdpr_profile_updated", "GDPR role updated"),
    ("program_profile_updated", "Company profile updated"),
    ("dsr_created", "Data subject request created"),
    ("dsr_updated", "Data subject request updated"),
    (
        "dsr_identity_updated",
        "Data subject request identity updated",
    ),
    ("dsr_clock_paused", "Data subject request clock paused"),
    ("dsr_clock_resumed", "Data subject request clock resumed"),
    (
        "dsr_deadline_extended",
        "Data subject request deadline extended",
    ),
    ("dsr_closed", "Data subject request closed"),
    ("dsr_anonymised", "Data subject request anonymised"),
    ("dsr_retention_run", "Data subject request retention run"),
    ("dsr_exported", "Data subject request register exported"),
    (
        "dsr_settings_updated",
        "Data subject request settings updated",
    ),
    ("audit_dsr_read", "Data subject request viewed"),
    ("incident_created", "Incident created"),
    ("incident_updated", "Incident updated"),
    ("incident_state_changed", "Incident status changed"),
    (
        "incident_breach_updated",
        "Incident breach assessment updated",
    ),
    (
        "incident_timeline_recorded",
        "Incident timeline entry recorded",
    ),
    ("incident_closed", "Incident closed"),
    (
        "incident_engagement_pinned",
        "Incident pinned to an audit engagement",
    ),
    (
        "incident_engagement_unpinned",
        "Incident removed from an audit engagement",
    ),
    ("audit_incident_read", "Incident viewed"),
    ("change_record_created", "Change record created"),
    (
        "change_record_submitted",
        "Change record submitted for approval",
    ),
    (
        "change_record_returned_to_draft",
        "Change record returned to draft",
    ),
    ("change_record_approved", "Change record approved"),
    ("change_record_rejected", "Change record rejected"),
    ("change_record_implemented", "Change record implemented"),
    ("change_record_closed", "Change record closed"),
    ("change_record_imported", "Change records imported"),
    (
        "change_record_settings_updated",
        "Change management settings updated",
    ),
    ("processing_activity_created", "Processing activity created"),
    ("processing_activity_revised", "Processing activity revised"),
    (
        "processing_activity_reviewed",
        "Processing activity reviewed",
    ),
    ("processing_dpia_screened", "DPIA screening recorded"),
    ("processing_dpia_recorded", "DPIA assessment recorded"),
    (
        "processing_register_exported",
        "Processing activity register exported",
    ),
    (
        "audit_privacy_assessment_selected",
        "Privacy assessment version shared with an audit engagement",
    ),
    (
        "audit_privacy_assessment_withdrawn",
        "Privacy assessment version withdrawn from an audit engagement",
    ),
    (
        "audit_processing_export_selected",
        "Processing register export shared with an audit engagement",
    ),
    (
        "audit_processing_export_removed",
        "Processing register export removed from an audit engagement",
    ),
    (
        "audit_processing_export_read",
        "Processing register export viewed",
    ),
    ("vulnerability_created", "Vulnerability recorded"),
    ("vulnerability_updated", "Vulnerability updated"),
    ("vulnerability_fixed", "Vulnerability marked fixed"),
    ("vulnerability_reopened", "Vulnerability reopened"),
    (
        "vulnerability_acceptance_proposed",
        "Vulnerability acceptance proposed",
    ),
    (
        "vulnerability_acceptance_approved",
        "Vulnerability acceptance approved",
    ),
    (
        "vulnerability_acceptance_rejected",
        "Vulnerability acceptance rejected",
    ),
    (
        "vulnerability_false_positive_proposed",
        "Vulnerability false positive proposed",
    ),
    (
        "vulnerability_false_positive_confirmed",
        "Vulnerability false positive confirmed",
    ),
    (
        "vulnerability_false_positive_rejected",
        "Vulnerability false positive rejected",
    ),
    (
        "vulnerability_policy_updated",
        "Vulnerability policy updated",
    ),
    ("vulnerability_imported", "Vulnerabilities imported"),
    (
        "vulnerability_reviewer_selected",
        "Vulnerability shared with an audit engagement",
    ),
    (
        "vulnerability_reviewer_unselected",
        "Vulnerability removed from an audit engagement",
    ),
    ("governance_cadence_updated", "Governance cadence updated"),
    ("internal_audit_created", "Internal audit created"),
    ("internal_audit_revised", "Internal audit revised"),
    (
        "internal_audit_finding_recorded",
        "Internal audit finding recorded",
    ),
    ("audit_internal_audit_read", "Internal audit viewed"),
    ("management_review_created", "Management review created"),
    ("management_review_revised", "Management review revised"),
    ("management_review_completed", "Management review completed"),
    ("audit_management_review_read", "Management review viewed"),
    ("nonconformity_created", "Nonconformity created"),
    ("nonconformity_revised", "Nonconformity revised"),
    (
        "nonconformity_effectiveness_reviewed",
        "Nonconformity effectiveness reviewed",
    ),
    ("audit_nonconformity_read", "Nonconformity viewed"),
    ("connector_scope_changed", "Connector scope changed"),
    ("connector_secret_rotated", "Connector credentials rotated"),
    ("connector_disconnected", "Connector disconnected"),
    ("connector_reconnected", "Connector reconnected"),
    ("github_evidence_captured", "GitHub evidence captured"),
    (
        "github_window_collected",
        "GitHub collection window recorded",
    ),
    ("github_schedule_configured", "GitHub schedule updated"),
    ("github_remediation_assigned", "GitHub remediation assigned"),
    ("github_remediation_verified", "GitHub remediation verified"),
    (
        "github_remediation_migrated",
        "GitHub remediation moved to connector remediation",
    ),
    ("github_repository_selected", "GitHub repository selected"),
    (
        "github_repository_out_of_scope",
        "GitHub repository marked out of scope",
    ),
    (
        "google_workspace_consented",
        "Google Workspace access approved",
    ),
    (
        "google_workspace_collected",
        "Google Workspace collection recorded",
    ),
    (
        "google_workspace_disconnected",
        "Google Workspace disconnected",
    ),
    (
        "google_schedule_configured",
        "Google Workspace schedule updated",
    ),
    (
        "google_roster_changed",
        "Google Workspace roster decision recorded",
    ),
    (
        "google_cloud_schedule_configured",
        "Google Cloud schedule updated",
    ),
    ("email_domain_added", "Email domain added"),
    ("email_domain_updated", "Email domain updated"),
    ("email_domain_removed", "Email domain removed"),
    (
        "email_domain_schedule_changed",
        "Email domain schedule updated",
    ),
    ("aws_schedule_configured", "AWS schedule updated"),
    ("azure_schedule_configured", "Azure schedule updated"),
    (
        "entra_schedule_configured",
        "Microsoft Entra ID schedule updated",
    ),
    (
        "entra_roster_changed",
        "Microsoft Entra ID roster decision recorded",
    ),
    ("okta_collected", "Okta check run"),
    ("okta_roster_changed", "Okta roster decision recorded"),
    ("okta_schedule_configured", "Okta schedule updated"),
    ("rippling_collected", "Rippling check run"),
    ("rippling_schedule_configured", "Rippling schedule updated"),
    ("jumpcloud_connected", "JumpCloud connected"),
    ("jumpcloud_disconnected", "JumpCloud disconnected"),
    ("jumpcloud_collected", "JumpCloud tests ran"),
    (
        "jumpcloud_schedule_configured",
        "JumpCloud schedule updated",
    ),
    ("supabase_collected", "Supabase check run"),
    ("supabase_schedule_configured", "Supabase schedule updated"),
    ("vercel_collected", "Vercel check run"),
    ("vercel_schedule_configured", "Vercel schedule updated"),
    ("cloudflare_collected", "Cloudflare check run"),
    (
        "cloudflare_schedule_configured",
        "Cloudflare schedule updated",
    ),
    ("netlify_collected", "Netlify check run"),
    ("netlify_schedule_configured", "Netlify schedule updated"),
    ("heroku_connected", "Heroku connected"),
    ("heroku_disconnected", "Heroku disconnected"),
    ("heroku_collected", "Heroku check run"),
    ("heroku_schedule_configured", "Heroku schedule updated"),
    ("render_connected", "Render connected"),
    ("render_disconnected", "Render disconnected"),
    ("render_collected", "Render check run"),
    ("render_schedule_configured", "Render schedule updated"),
    ("digitalocean_connected", "DigitalOcean connected"),
    ("digitalocean_disconnected", "DigitalOcean disconnected"),
    ("digitalocean_collected", "DigitalOcean check run"),
    (
        "digitalocean_schedule_configured",
        "DigitalOcean schedule updated",
    ),
    ("mongodb_atlas_connected", "MongoDB Atlas connected"),
    ("mongodb_atlas_disconnected", "MongoDB Atlas disconnected"),
    ("mongodb_atlas_collected", "MongoDB Atlas check run"),
    (
        "mongodb_atlas_schedule_configured",
        "MongoDB Atlas schedule updated",
    ),
    ("intune_collected", "Microsoft Intune check run"),
    (
        "intune_schedule_configured",
        "Microsoft Intune schedule updated",
    ),
    ("jamf_pro_collected", "Jamf Pro check run"),
    ("jamf_pro_schedule_configured", "Jamf Pro schedule updated"),
    ("kandji_collected", "Kandji (Iru) check run"),
    (
        "kandji_schedule_configured",
        "Kandji (Iru) schedule updated",
    ),
    ("fleet_collected", "Fleet check run"),
    ("fleet_schedule_configured", "Fleet schedule updated"),
    ("personio_collected", "Personio check run"),
    ("personio_schedule_configured", "Personio schedule updated"),
    ("auth0_collected", "Auth0 check run"),
    ("auth0_schedule_configured", "Auth0 schedule updated"),
    ("tailscale_collected", "Tailscale check run"),
    (
        "tailscale_schedule_configured",
        "Tailscale schedule updated",
    ),
    ("sentinelone_collected", "SentinelOne check run"),
    (
        "sentinelone_schedule_configured",
        "SentinelOne schedule updated",
    ),
    ("sentry_collected", "Sentry check run"),
    ("sentry_schedule_configured", "Sentry schedule updated"),
    ("notion_collected", "Notion check run"),
    ("notion_schedule_configured", "Notion schedule updated"),
    ("confluence_collected", "Confluence check run"),
    (
        "confluence_schedule_configured",
        "Confluence schedule updated",
    ),
    ("zendesk_collected", "Zendesk check run"),
    ("zendesk_schedule_configured", "Zendesk schedule updated"),
    ("asset_recorded", "Asset recorded"),
    ("asset_updated", "Asset updated"),
    ("asset_retired", "Asset retired"),
    ("ad_hoc_task_recorded", "Task recorded"),
    ("work_marked_not_relevant", "Marked not relevant"),
    ("azure_devops_connected", "Azure DevOps connected"),
    ("azure_devops_disconnected", "Azure DevOps disconnected"),
    ("azure_devops_collected", "Azure DevOps check run"),
    (
        "azure_devops_schedule_configured",
        "Azure DevOps schedule updated",
    ),
    (
        "azure_devops_repository_decided",
        "Azure DevOps repository decision recorded",
    ),
    (
        "azure_devops_retrospective_approved",
        "Azure DevOps retrospective approval recorded",
    ),
    ("bitbucket_connected", "Bitbucket Cloud connected"),
    ("bitbucket_disconnected", "Bitbucket Cloud disconnected"),
    ("bitbucket_collected", "Bitbucket Cloud check run"),
    (
        "bitbucket_schedule_configured",
        "Bitbucket Cloud schedule updated",
    ),
    (
        "bitbucket_repository_decided",
        "Bitbucket Cloud repository decision recorded",
    ),
    (
        "bitbucket_retrospective_approved",
        "Bitbucket Cloud retrospective approval recorded",
    ),
    (
        "bitbucket_manual_evidence_recorded",
        "Bitbucket Cloud manual evidence recorded",
    ),
    ("gitlab_connected", "GitLab connected"),
    ("gitlab_disconnected", "GitLab disconnected"),
    ("gitlab_collected", "GitLab check run"),
    ("gitlab_schedule_configured", "GitLab schedule updated"),
    ("gitlab_project_decided", "GitLab project decision recorded"),
    (
        "gitlab_retrospective_approved",
        "GitLab retrospective approval recorded",
    ),
    ("prowler_scan_imported", "Prowler scan imported"),
    (
        "prowler_import_settings_updated",
        "Prowler import settings updated",
    ),
    (
        "prowler_framework_suggestion_decided",
        "Prowler framework suggestion decided",
    ),
    (
        "prowler_scan_source_downloaded",
        "Prowler scan source downloaded",
    ),
    (
        "crowdstrike_falcon_collected",
        "CrowdStrike Falcon check run",
    ),
    (
        "crowdstrike_falcon_schedule_configured",
        "CrowdStrike Falcon schedule updated",
    ),
    (
        "microsoft_defender_endpoint_collected",
        "Microsoft Defender for Endpoint check run",
    ),
    (
        "microsoft_defender_endpoint_schedule_configured",
        "Microsoft Defender for Endpoint schedule updated",
    ),
    ("datadog_collected", "Datadog check run"),
    ("datadog_schedule_configured", "Datadog schedule updated"),
    ("knowbe4_collected", "KnowBe4 check run"),
    ("knowbe4_schedule_configured", "KnowBe4 schedule updated"),
    ("onepassword_collected", "1Password check run"),
    (
        "onepassword_schedule_configured",
        "1Password schedule updated",
    ),
    ("pagerduty_collected", "PagerDuty check run"),
    (
        "pagerduty_schedule_configured",
        "PagerDuty schedule updated",
    ),
    ("bamboohr_collected", "BambooHR check run"),
    ("bamboohr_schedule_configured", "BambooHR schedule updated"),
    ("deel_collected", "Deel check run"),
    ("deel_schedule_configured", "Deel schedule updated"),
    ("sophos_central_collected", "Sophos Central check run"),
    (
        "sophos_central_schedule_configured",
        "Sophos Central schedule updated",
    ),
    (
        "iso27001_soa_draft_created",
        "ISO 27001 Statement of Applicability draft created",
    ),
    (
        "iso27001_soa_draft_updated",
        "ISO 27001 Statement of Applicability draft updated",
    ),
    (
        "iso27001_soa_approved",
        "ISO 27001 Statement of Applicability approved",
    ),
    (
        "iso27001_soa_exported",
        "ISO 27001 Statement of Applicability exported",
    ),
    ("risk_method_updated", "Risk assessment method updated"),
    (
        "risk_treatment_item_created",
        "Risk treatment plan item added",
    ),
    (
        "risk_treatment_item_updated",
        "Risk treatment plan item updated",
    ),
    (
        "risk_treatment_item_cancelled",
        "Risk treatment plan item cancelled",
    ),
    ("risk_snapshot_created", "Risk assessment snapshot frozen"),
    (
        "risk_snapshot_exported",
        "Risk assessment snapshot exported",
    ),
    ("isms_objective_recorded", "ISMS objective recorded"),
    ("governance_recorded", "Governance record saved"),
    ("isms_register_recorded", "ISMS register recorded"),
    (
        "isms_register_suggestion_dismissed",
        "ISMS register suggestion dismissed",
    ),
    (
        "isms_register_suggestion_restored",
        "ISMS register suggestion restored",
    ),
    ("isms_register_approved", "ISMS register approved"),
    ("isms_register_exported", "ISMS register exported"),
    (
        "hipaa_sra_assessment_created",
        "HIPAA security risk assessment created",
    ),
    (
        "hipaa_sra_version_completed",
        "HIPAA security risk assessment version completed",
    ),
    (
        "hipaa_sra_version_started",
        "HIPAA security risk assessment version started",
    ),
    ("hipaa_sra_risk_linked", "HIPAA threat linked to a risk"),
    (
        "hipaa_sra_exported",
        "HIPAA security risk assessment exported",
    ),
    (
        "audit_iso27001_soa_selected",
        "ISO 27001 Statement of Applicability selected for audit",
    ),
    (
        "audit_iso27001_soa_removed",
        "ISO 27001 Statement of Applicability removed from audit",
    ),
    (
        "audit_iso27001_soa_read",
        "Selected ISO 27001 Statement of Applicability viewed",
    ),
    (
        "audit_risk_snapshot_selected",
        "Risk assessment snapshot selected for audit",
    ),
    (
        "audit_risk_snapshot_removed",
        "Risk assessment snapshot removed from audit",
    ),
    (
        "audit_risk_snapshot_read",
        "Selected risk assessment snapshot viewed",
    ),
    (
        "program_responsibility_holder_changed",
        "Responsibility holder changed",
    ),
    (
        "audit_responsibilities_selected",
        "Responsibilities shared with the audit team",
    ),
    (
        "audit_responsibilities_removed",
        "Responsibilities removed from audit",
    ),
    (
        "audit_responsibilities_read",
        "Shared responsibilities viewed",
    ),
    ("audit_population_generated", "Audit population generated"),
    (
        "audit_population_released",
        "Audit population shared with the audit team",
    ),
    ("audit_population_read", "Audit population viewed"),
    ("audit_population_exported", "Audit population exported"),
    ("audit_population_sample_drawn", "Audit samples drawn"),
    ("audit_request_created", "Audit request made"),
    ("audit_requests_imported", "Audit requests imported"),
    ("audit_request_assigned", "Audit request assigned"),
    (
        "audit_request_message_posted",
        "Audit request message posted",
    ),
    (
        "audit_request_answer_prepared",
        "Audit request answer prepared",
    ),
    ("audit_request_answer_sent", "Audit request answer sent"),
    ("audit_request_accepted", "Audit request answer accepted"),
    ("audit_request_returned", "Audit request answer returned"),
    ("audit_request_withdrawn", "Audit request withdrawn"),
    (
        "audit_request_attachment_read",
        "Audit request attachment downloaded",
    ),
    ("jira_collected", "Jira Cloud check run"),
    ("jira_schedule_configured", "Jira Cloud schedule updated"),
    ("linear_collected", "Linear check run"),
    ("linear_schedule_configured", "Linear schedule updated"),
    ("retention_rule_updated", "Evidence retention rule updated"),
    (
        "retention_run_completed",
        "Evidence retention run completed",
    ),
    ("legal_hold_placed", "Legal hold placed"),
    ("legal_hold_released", "Legal hold released"),
    ("evidence_redacted", "Redacted copy created"),
    (
        "audit_export_restriction_updated",
        "Audit export restrictions updated",
    ),
    ("audit_record_withdrawn", "Shared audit record withdrawn"),
    ("audit_record_access_denied", "Audit record access refused"),
    ("dsr_erasure_executed", "DSR erasure executed"),
    (
        "scope_entry_first_day_corrected",
        "Scope entry first day corrected",
    ),
    ("snyk_collected", "Snyk check run"),
    ("snyk_schedule_configured", "Snyk schedule updated"),
    ("snowflake_collected", "Snowflake check run"),
    (
        "snowflake_schedule_configured",
        "Snowflake schedule updated",
    ),
    (
        "people_joins_screening_imported",
        "Pre-employment screening import recorded",
    ),
    (
        "people_joins_training_imported",
        "Training completion import recorded",
    ),
    ("people_joins_collected", "People joins check run"),
    ("notification_email_updated", "Notification email updated"),
    ("notification_email_removed", "Notification email removed"),
    (
        "notification_destination_created",
        "Notification destination created",
    ),
    (
        "notification_destination_updated",
        "Notification destination updated",
    ),
    (
        "notification_destination_removed",
        "Notification destination removed",
    ),
    (
        "notification_destination_secret_rotated",
        "Notification destination signing secret rotated",
    ),
    (
        "notification_settings_updated",
        "Notification settings updated",
    ),
    (
        "notification_delivery_retried",
        "Notification delivery retried",
    ),
    ("tenable_vm_collected", "Tenable VM check run"),
    (
        "tenable_vm_schedule_configured",
        "Tenable VM schedule updated",
    ),
    ("qualys_vmdr_collected", "Qualys VMDR check run"),
    (
        "qualys_vmdr_schedule_configured",
        "Qualys VMDR schedule updated",
    ),
];

/// Returns true when `kind` is a known `access_events.kind` value.
pub fn is_known_kind(kind: &str) -> bool {
    EVENT_LABELS.iter().any(|(candidate, _)| *candidate == kind)
}

/// Returns the plain-English label for `kind`, falling back to `"Recorded activity"`.
pub fn event_label(kind: &str) -> &'static str {
    EVENT_LABELS
        .iter()
        .find(|(candidate, _)| *candidate == kind)
        .map(|(_, label)| *label)
        .unwrap_or("Recorded activity")
}

/// Plain-English labels for the four risk acceptance / check exception reason codes, matching
/// `apps/web/src/risk-register/acceptance.ts`.
pub const EXCEPTION_REASON_LABELS: &[(&str, &str)] = &[
    (
        "RESIDUAL_RISK_WITHIN_APPETITE",
        "Residual risk within approved organizational risk appetite",
    ),
    (
        "PROPORTIONALITY_COST_VS_IMPACT",
        "Mitigation cost grossly disproportionate to low impact",
    ),
    (
        "SHARED_CLOUD_PLATFORM_LIMITATION",
        "Inherent third-party cloud/SaaS platform architecture limit",
    ),
    (
        "INSURED_OR_CONTRACTUALLY_CAPPED",
        "Residual financial impact partially transferred with documented acceptance of remainder",
    ),
];

/// Returns the plain-English label for a check exception or risk acceptance reason code.
pub fn exception_reason_label(
    code: crate::control_register::program_risks::acceptances::RiskAcceptanceReason,
) -> &'static str {
    use crate::control_register::program_risks::acceptances::RiskAcceptanceReason;
    match code {
        RiskAcceptanceReason::ResidualRiskWithinAppetite => {
            "Residual risk within approved organizational risk appetite"
        }
        RiskAcceptanceReason::ProportionalityCostVsImpact => {
            "Mitigation cost grossly disproportionate to low impact"
        }
        RiskAcceptanceReason::SharedCloudPlatformLimitation => {
            "Inherent third-party cloud/SaaS platform architecture limit"
        }
        RiskAcceptanceReason::InsuredOrContractuallyCapped => {
            "Residual financial impact partially transferred with documented acceptance of remainder"
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// Migrations that extend the installed constraint with their own kinds, in order.
    const DYNAMIC_CHECKS: &[&str] = &[
        include_str!("../../../../migrations/0309_custom_framework_editor.sql"),
        include_str!("../../../../migrations/0327_ad_hoc_tasks_and_not_relevant.sql"),
        include_str!("../../../../migrations/0328_comment_edits_and_sign_in_factors.sql"),
        include_str!("../../../../migrations/0331_hipaa_security_risk_assessment.sql"),
        include_str!("../../../../migrations/0332_ai_assistant_changes.sql"),
        include_str!("../../../../migrations/0335_workspace_brand.sql"),
        include_str!("../../../../migrations/0338_isms_register_suggestions.sql"),
        include_str!("../../../../migrations/0339_isms_register_approvals.sql"),
        include_str!("../../../../migrations/0347_policy_signatures.sql"),
        include_str!("../../../../migrations/0348_cookie_consent.sql"),
        include_str!("../../../../migrations/0350_governance_registers.sql"),
        include_str!("../../../../migrations/0412_task_sync.sql"),
        include_str!("../../../../migrations/0413_trust_updates.sql"),
        include_str!("../../../../migrations/0421_language_settings.sql"),
        include_str!("../../../../migrations/0469_platform_workspaces.sql"),
        include_str!("../../../../migrations/0474_assessment_access_events.sql"),
        include_str!("../../../../migrations/0497_member_name_changed.sql"),
        include_str!("../../../../migrations/0504_embedded_sign_in.sql"),
        include_str!("../../../../migrations/0505_workspace_branding.sql"),
        include_str!("../../../../migrations/0511_signature_requests.sql"),
        include_str!("../../../../migrations/0524_sentry_notion_confluence_zendesk_connectors.sql"),
    ];
    const CUSTOM_ROLES_CHECK: &str = include_str!("../../../../migrations/0310_custom_roles.sql");
    const LAST_LITERAL_CHECK: &str = include_str!("../../../../migrations/0308_ai_drafting.sql");

    #[test]
    fn event_labels_cover_every_kind_in_latest_access_events_check() {
        // Later migrations extend the live constraint. Cover the inherited list and their arguments.
        let migration = LAST_LITERAL_CHECK;
        let start = migration
            .find("ALTER TABLE access_events ADD CHECK (kind IN (")
            .expect("kind check in latest migration");
        let body = &migration[start..];
        let open = body.find("IN (").expect("IN clause") + 4;
        let close = body[open..].find("));").expect("closing parens");
        let mut list = body[open..open + close].to_owned();
        for dynamic in DYNAMIC_CHECKS {
            // A single kind can be quoted in the format string itself (0497).
            if let Some((_, literal)) = dynamic.split_once("CHECK ((%s) OR kind = ''") {
                let (kind, _) = literal.split_once("''").expect("closing event literal");
                list = format!("{list},'{kind}'");
                continue;
            }
            let additions = dynamic
                .split_once("previous_check,")
                .or_else(|| dynamic.split_once("installed,"))
                .expect("dynamic check arguments")
                .1
                .split_once(");")
                .expect("end of format call")
                .0;
            list = format!("{list},{additions}");
        }
        let (_, roles) = CUSTOM_ROLES_CHECK
            .split_once("kind IN (")
            .expect("kind check in custom roles migration");
        let (roles, _) = roles.split_once("))").expect("closing parens");
        list = format!("{list},{roles}");
        let mut db_kinds = BTreeSet::new();
        let mut rest = list.as_str();
        while let Some(first) = rest.find('\'') {
            rest = &rest[first + 1..];
            let end = rest.find('\'').expect("closing quote");
            db_kinds.insert(&rest[..end]);
            rest = &rest[end + 1..];
        }
        assert_eq!(db_kinds.len(), 451);
        let known: BTreeSet<&str> = EVENT_LABELS.iter().map(|(kind, _)| *kind).collect();
        let missing: Vec<&str> = db_kinds.difference(&known).copied().collect();
        assert!(
            missing.is_empty(),
            "event kinds in migration missing from EVENT_LABELS: {missing:?}"
        );
    }
}
