# Recovery export for one workspace

**Proposal for [#1401](https://github.com/1lker/openCompliance/issues/1401).**
The owner must review the security design before implementation starts.
The acceptance criterion is an offline restore into an empty installation
with exactly the selected workspace's portable records and evidence.

Only the source and target of a `multi` deployment may use this workflow.
With `OPEN_COMPLIANCE_DEPLOYMENT_MODE` unset or `single`, keep first setup,
settings, screens, routes and recovery unchanged. Register no export
operations, start no worker and require no storage or keys in that mode.

[Installation recovery](../workspace-recovery.md) stays separate.
Despite its name, [workspace-recovery.sh](../../scripts/workspace-recovery.sh)
writes a PostgreSQL dump of the installation, a manifest with secret
references and, for external storage, an evidence archive. Never run it
for this job, even as an intermediate step. Filtering that backup would
already have copied other companies' data.

## Who can start and check a job

- The [platform API](../api.md#platform-api) guard admits the mounted
  platform key for an active or suspended workspace. Preserve its request
  budget, backend-only authentication and call logging. The key cannot
  impersonate a member, read records or choose a recipient.
- A directly signed-in workspace administrator may request the same job
  for their active workspace. Derive the workspace from the guarded
  transaction. Exclude embedded sessions, service accounts and other
  roles. Recheck membership, role and suspension before reading and
  before publication. Fail a revoked request. A platform caller can
  request a fresh job during suspension.
- Authorize status reads the same way, binding the opaque job ID to the
  authorized workspace. A foreign job and a missing job give identical
  404 responses. Both operations return only job ID and state on success.
  No contents, counts, digest, path, download link or storage credential
  crosses either interface. Only the storage operator can release a copy
  after independently checking the recipient and workspace.

## Snapshot boundary

Read one repeatable-read, read-only database snapshot at the current
migration level. Record its UTC time as `backupTakenAt`. Keep an explicit
versioned list of record types, portable fields, ownership joins and
excluded fields. Review it with each schema change. Refuse an unclassified
table, field or reference. Never serialize whole rows by default.

| Include | Rule |
| --- | --- |
| Workspace and settings | Preserve ID, display name, non-secret policies, retention, legal holds, branding, connector selections and schedule definitions. Keep external actions disabled on restore. |
| People and records | Preserve workspace memberships, role definitions and assignments, local attribution, controls, checks, reviews, audits, risks, tasks, training, comments, signatures and their history. Project only workspace-local fields of shared identities. Keep public verification material for historical signatures. |
| Activity | Preserve this workspace's event order, timestamps, local actors and allowed details through the snapshot. Project structured payloads field by field. The job's later outcome remains at the source. |
| Evidence | Include authorized inline bytes, live private files, versions and their relationships. Preserve tombstones and redaction restrictions without recovering purged bytes. |

Filter every root by workspace ID. Reach children without that column
through a declared parent in the same snapshot. Check both ends of every
relationship, including IDs inside structured data. Resolve built-in
catalogue references against the target release. Fail on a foreign or
unresolved dependency. Never follow an arbitrary link to complete a row.

For private evidence use
[`evidence_object_references`](../../apps/api/migrations/0512_signature_evidence.sql)
with the selected workspace ID and `live`. Confirm each reference against
its included owning record and object access rules before reading the
store. Require equality between the two sets of live digests. Read each
distinct object once and verify its length and SHA-256. A shared digest
allows only the bytes independently referenced here. Omit all other
owners and reference counts. Never enumerate the source store or use
the installation-wide `live_evidence_objects` view for selection. If a
purge wins the race or a required object fails verification, fail the job.

### Never export

- Another workspace's rows, files or settings, global identity profiles,
  deployment logs, sign-up queue, installation identity, database roles,
  migration ledger, restore markers or operational job queues.
- Environment or file settings, secret references, platform key, server
  encryption secret, private signing keys, connector or webhook secrets,
  including this workspace's sealed values. Omit credential-bearing URLs.
- Sessions, access codes, invitations, first setup tokens, OIDC attempts,
  challenges, password resets, password hashes, passkeys, MFA material,
  bearer tokens, token hashes and reusable access grants.

Keep historical attribution without granting access. Where a required
credential cannot be omitted, represent the integration as disconnected.
If no safe representation exists, fail and require a format review.
Treat free text and uploaded files as sensitive even after field selection.
A user may have put confidential data inside them.

### V1 table inventory

The [field inventory](../../apps/api/crates/audit/src/workspace_export/v1.rs)
groups columns by treatment at migration 0590. The table below groups
tables with the same rule. Installation-level tables stay on the target.
Every export rule excludes rows belonging to any other workspace.
Follow both cookie joins to reach `cookie_sites.workspace_id`.

`Portable` still requires the reference and access checks above. `Project`
requires a reviewed projection before use, including nested fields, private
bytes and URLs. Refuse unreviewed payloads or credential-bearing addresses.
Keep public verification keys and historical decisions. Reissue access
grants, reconnect integrations and reverify domains separately. Retain
schedule definitions without leases, job queues or delivery state.

**Open for field review.** Stored hashes, including evidence digests and
signature file hashes, cannot pass the column guard. Operational exclusions
include these derived values and request replay data. Evidence selection
still needs source-side references. Before implementing a writer, specify
how to bind verified objects to records and preserve historical proofs,
including tombstones whose bytes no longer exist. Fail if a required
relationship or proof cannot be reconstructed. The same applies to
required credential fields on disconnected records.

Keep `signing_views` and `signing_confirmations` as history only. Both
omit `session_ref`, part of their foreign key. Review a non-authorizing
link before restore. Likewise, preserve audit assignments and Trust
Center decisions as history without reinstating access or publication.

| Classification and ownership | Tables |
| --- | --- |
| Installation level | `_sqlx_migrations`, `connector_settings`, `connector_switches`, `evidence_object_removals`, `installation_identity`, `notification_channels`, `oauth_clients`, `oidc_session_policy`, `platform_calls` |
| Installation level | `platform_deleted_workspaces`, `release_history`, `shipped_starter_control_tests`, `shipped_test_rule_frameworks` |
| Never · installation | `company_signup_requests`, `signup_confirmation_mail` |
| Never · sign-in material | `access_codes`, `api_token_controls`, `api_token_custom_lists`, `api_token_custom_rules`, `api_token_evidence_requests`, `api_tokens`, `embed_links`, `first_setup_token`, `google_workspace_grants` |
| Never · sign-in material | `identity_invitations`, `member_passkeys`, `member_passwords`, `member_recovery_codes`, `member_sign_in_factors`, `oauth_authorization_codes`, `oauth_grants`, `oauth_used_refresh_tokens`, `oidc_identities` |
| Never · sign-in material | `oidc_login_attempts`, `passkey_registrations`, `passkey_sign_ins`, `password_resets`, `platform_invitation_deliveries`, `policy_acknowledgement_grants`, `provider_sign_ins`, `review_grants` |
| Never · sign-in material | `saml_assertions`, `saml_requests`, `sessions`, `sign_in_challenges`, `slack_install_states` |
| Never · operational | `ai_assistant_write_receipts`, `api_token_record_writes`, `audit_phase_heads`, `azure_devops_pr_checkpoints`, `bitbucket_pr_checkpoints`, `change_record_api_submissions`, `check_result_heads`, `collection_alerts` |
| Never · operational | `connector_account_identities`, `control_evidence_request_batches`, `framework_editor_requests`, `github_collection_checkpoints`, `gitlab_collection_checkpoints`, `incident_mutation_requests`, `live_connector_heads`, `migration_upload_sessions` |
| Never · operational | `my_work_batches`, `notification_deliveries`, `notification_digest_items`, `notification_digests`, `notification_events`, `policy_distribution_requests`, `program_owner_batches`, `remediation_task_requests` |
| Never · operational | `review_mutation_requests`, `task_sync_receipts`, `trust_center_intake_limits`, `trust_center_mail`, `trust_center_unconfirmed_requests`, `workspace_daily_usage`, `workspace_export_jobs`, `workspace_member_requests`, `workspace_request_windows` |
| Export · id | `workspaces` |
| Export · cookie_sites via site_key | `cookie_notices` |
| Export · cookie_notices via site_key and version | `cookie_decisions`, `cookie_observations` |
| Export · workspace_id | `access_events`, `access_review_accounts`, `access_review_evidence`, `access_review_former_roles`, `access_review_schedules`, `access_reviews`, `ad_hoc_tasks`, `ai_drafting_settings`, `anthropic_check_schedules`, `anthropic_runs`, `applicability_statement_entries` |
| Export · workspace_id | `applicability_statement_receipt_links`, `asset_events`, `asset_syncs`, `assets`, `audit_engagement_access_changes`, `audit_engagement_applicability_statements`, `audit_engagement_assessments`, `audit_engagement_assurance_changes` |
| Export · workspace_id | `audit_engagement_changes`, `audit_engagement_checks`, `audit_engagement_controls`, `audit_engagement_data_subject_requests`, `audit_engagement_document_versions`, `audit_engagement_feedback`, `audit_engagement_figures`, `audit_engagement_github_population`, `audit_engagement_github_samples` |
| Export · workspace_id | `audit_engagement_github_windows`, `audit_engagement_governance`, `audit_engagement_incidents`, `audit_engagement_internal_audits`, `audit_engagement_iso27001_soa`, `audit_engagement_management_reviews`, `audit_engagement_manual_evidence`, `audit_engagement_nonconformities` |
| Export · workspace_id | `audit_engagement_phases`, `audit_engagement_policies`, `audit_engagement_policy_pins`, `audit_engagement_policy_rosters`, `audit_engagement_policy_versions`, `audit_engagement_population_draws`, `audit_engagement_population_rows`, `audit_engagement_population_samples` |
| Export · workspace_id | `audit_engagement_populations`, `audit_engagement_processing_exports`, `audit_engagement_prowler_evidence`, `audit_engagement_reports`, `audit_engagement_request_answers`, `audit_engagement_request_messages`, `audit_engagement_requests`, `audit_engagement_responsibilities` |
| Export · workspace_id | `audit_engagement_reviewers`, `audit_engagement_risk_snapshots`, `audit_engagement_risks`, `audit_engagement_scope_entries`, `audit_engagement_vendors`, `audit_engagements`, `audit_handoff_exports`, `audit_programme` |
| Export · workspace_id | `auth0_check_schedules`, `auth0_runs`, `aws_accounts`, `aws_accounts_before`, `aws_check_schedules`, `aws_runs`, `azure_check_schedules`, `azure_devops_connections`, `azure_devops_identities`, `azure_devops_open_emergency_prs` |
| Export · workspace_id | `azure_devops_pr_authors`, `azure_devops_projects`, `azure_devops_repositories`, `azure_devops_retrospective_approvals`, `azure_devops_runs`, `azure_runs`, `bamboohr_check_schedules`, `bamboohr_runs` |
| Export · workspace_id | `bitbucket_connections`, `bitbucket_manual_evidence`, `bitbucket_open_emergency_prs`, `bitbucket_pr_authors`, `bitbucket_repositories`, `bitbucket_retrospective_approvals`, `bitbucket_runs`, `bitbucket_workspace_identities` |
| Export · workspace_id | `change_import_batches`, `change_record_evidence_documents`, `change_record_history`, `change_record_settings`, `change_records`, `check_draft_events`, `check_drafts`, `check_exception_coverage` |
| Export · workspace_id | `check_exception_decisions`, `check_exception_proposals`, `check_exception_retests`, `checks`, `clerk_check_schedules`, `clerk_runs`, `cloudflare_check_schedules`, `cloudflare_runs` |
| Export · workspace_id | `confluence_check_schedules`, `confluence_runs`, `connector_check_left_out`, `connector_check_records`, `connector_check_untested`, `connector_health_events`, `connector_inventory`, `connector_read_targets`, `connector_repositories_chosen_before`, `connector_repositories_left`, `connector_repositories_left_before`, `connector_settings_removals`, `connector_test_selections`, `control_adoption_entries`, `control_adoptions` |
| Export · workspace_id | `control_document_pins`, `control_evidence_item_checks`, `control_evidence_item_documents`, `control_evidence_item_revisions`, `control_evidence_items`, `control_evidence_links`, `control_evidence_request_documents`, `control_evidence_request_due_changes` |
| Export · workspace_id | `control_evidence_request_periods`, `control_evidence_request_reassignments`, `control_evidence_request_reviews`, `control_evidence_request_submissions`, `control_evidence_requests`, `control_framework_references`, `control_manual_evidence`, `control_prowler_evidence`, `control_suggestion_decisions` |
| Export · workspace_id | `control_restore_drill_links`, `control_scope_links`, `cookie_sites`, `crowdstrike_falcon_check_schedules`, `crowdstrike_falcon_runs`, `custom_list_records`, `custom_lists`, `custom_rule_results`, `custom_rule_versions`, `custom_rules` |
| Export · workspace_id | `data_subject_request_requesters`, `data_subject_requests`, `datadog_check_schedules`, `datadog_runs`, `deel_check_schedules`, `deel_runs`, `deleted_connector_results`, `device_rosters`, `device_statement_askable`, `device_statement_requests`, `device_statements`, `digitalocean_check_schedules` |
| Export · workspace_id | `digitalocean_connections`, `digitalocean_runs`, `document_seal_keys`, `document_signature_requests`, `document_signatures`, `doppler_check_schedules`, `doppler_runs`, `dora_register_entity_revisions`, `dora_register_function_revisions`, `dora_register_group_revisions`, `dpia_additional_activities` |
| Export · workspace_id | `dsr_affected_systems`, `dsr_clock_pauses`, `dsr_erasure_retained_items`, `dsr_erasure_runs`, `dsr_events`, `dsr_workspace_settings`, `email_domain_runs`, `email_domain_schedules` |
| Export · workspace_id | `email_domains`, `entra_admin_accounts`, `entra_admin_roster`, `entra_check_schedules`, `entra_roster_decisions`, `entra_roster_state`, `entra_runs`, `evidence_document_versions` |
| Export · workspace_id | `evidence_documents`, `evidence_forms`, `evidence_legal_holds`, `evidence_lifecycle_event_details`, `evidence_prechecks`, `evidence_redactions`, `evidence_retention_rules`, `evidence_retention_runs`, `evidence_retention_tombstones` |
| Export · workspace_id | `external_finding_assignments`, `external_finding_edits`, `external_finding_report_files`, `external_finding_reports`, `external_findings`, `finding_message_templates`, `fleet_check_schedules`, `fleet_runs` |
| Export · workspace_id | `framework_level_choices`, `framework_pack_activations`, `framework_pack_editors`, `framework_pack_requirements`, `framework_packs`, `framework_requirement_mapping_gaps`, `framework_requirement_mappings`, `gdpr_workspace_profiles`, `github_change_captures`, `github_check_schedules` |
| Export · workspace_id | `github_collection_runs`, `github_installation_servers`, `github_open_emergency_changes`, `github_organization_reads`, `github_repositories`, `github_repository_names`, `github_retrospective_approvals`, `github_scheduled_check_run_checks`, `github_scheduled_check_runs`, `github_scope_observations`, `gitlab_collection_windows` |
| Export · workspace_id | `gitlab_connections`, `gitlab_observed_mrs`, `gitlab_open_emergency_mrs`, `gitlab_project_identities`, `gitlab_projects`, `gitlab_retrospective_approvals`, `gitlab_runs`, `google_admin_accounts` |
| Export · workspace_id | `google_admin_discoveries`, `google_admin_roster`, `google_cloud_exclusions`, `google_cloud_runs`, `google_cloud_schedules`, `google_directory_runs`, `google_roster_decisions`, `google_roster_state`, `google_workspace_schedules` |
| Export · workspace_id | `governance_revisions`, `handoff_signing_keys`, `hetzner_check_schedules`, `hetzner_runs`, `hibob_check_schedules`, `hibob_erased_people`, `hibob_runs`, `hipaa_sra_assessments`, `hipaa_sra_safeguard_answers`, `hipaa_sra_threat_ratings`, `hipaa_sra_versions`, `hr_rosters`, `in_app_notifications` |
| Export · workspace_id | `incident_breach_assessments`, `incident_controls`, `incident_documents`, `incident_exercises`, `incident_follow_ups`, `incident_risks`, `incident_scope_entries`, `incident_timeline_entries` |
| Export · workspace_id | `incident_workspace_settings`, `incidents`, `internal_audit_findings`, `internal_audit_revision_controls`, `internal_audit_revision_scope_entries`, `internal_audit_revisions`, `internal_audits`, `intune_check_schedules` |
| Export · workspace_id | `intune_runs`, `isms_objectives`, `isms_register_approvals`, `isms_register_revisions`, `isms_register_suggestion_dismissals`, `iso27001_soa_draft_editors`, `iso27001_soa_entries`, `iso27001_soa_versions`, `jamf_pro_check_schedules` |
| Export · workspace_id | `jamf_pro_runs`, `jira_check_schedules`, `jira_runs`, `jumpcloud_connections`, `jumpcloud_runs`, `kandji_check_schedules`, `kandji_runs`, `knowbe4_check_schedules` |
| Export · workspace_id | `knowbe4_runs`, `kubernetes_check_schedules`, `kubernetes_runs`, `linear_check_schedules`, `linear_runs`, `management_review_actions`, `management_review_revision_audits`, `management_review_revision_nonconformities` |
| Export · workspace_id | `management_review_revisions`, `management_reviews`, `member_handover_items`, `member_handovers`, `member_notification_preferences`, `member_notification_settings`, `microsoft_defender_endpoint_check_schedules`, `microsoft_defender_endpoint_runs` |
| Export · workspace_id | `migration_import_links`, `migration_imports`, `migration_source_links`, `migration_unresolved_items`, `mongodb_atlas_check_schedules`, `mongodb_atlas_connections`, `mongodb_atlas_runs`, `netlify_check_schedules` |
| Export · workspace_id | `netlify_runs`, `new_hire_checklist_steps`, `new_hire_confirmation_documents`, `new_hire_confirmations`, `new_hire_date_changes`, `new_hire_open_steps`, `new_hire_recorded_steps`, `new_hire_step_results` |
| Export · workspace_id | `new_hire_steps`, `new_hires`, `nonconformities`, `nonconformity_effectiveness_reviews`, `nonconformity_revisions`, `notification_destinations`, `notion_check_schedules`, `notion_runs`, `observations` |
| Export · workspace_id | `oci_check_schedules`, `oci_runs`, `offboarding_confirmation_documents`, `offboarding_confirmations`, `offboarding_overdue_items`, `offboarding_settings`, `offboarding_systems`, `okta_admin_accounts` |
| Export · workspace_id | `okta_admin_roster`, `okta_check_schedules`, `okta_roster_decisions`, `okta_runs`, `onepassword_check_schedules`, `onepassword_runs`, `openai_check_schedules`, `openai_runs` |
| Export · workspace_id | `pagerduty_check_schedules`, `pagerduty_runs`, `people_joins_runs`, `people_joins_screening_imports`, `people_joins_training_imports`, `people_list_confirmations`, `people_source_accounts`, `people_source_decisions`, `people_source_first_reads`, `people_sources`, `personio_check_schedules`, `personio_runs`, `policy_acknowledgement_assignments` |
| Export · workspace_id | `policy_acknowledgements`, `policy_audience_group_members`, `policy_audience_groups`, `policy_audience_rules`, `policy_directory_exclusions`, `policy_directory_people`, `policy_directory_person_departures`, `policy_distribution_events` |
| Export · workspace_id | `policy_distribution_recipient_reopenings`, `policy_distribution_recipients`, `policy_distribution_rounds`, `policy_distribution_settings`, `policy_exception_decisions`, `policy_exceptions`, `policy_participants`, `policy_pictures`, `policy_votes`, `posthog_check_schedules`, `posthog_runs` |
| Export · workspace_id | `processing_activities`, `processing_activity_dpia_risks`, `processing_activity_dpia_screenings`, `processing_activity_dpias`, `processing_activity_exports`, `processing_activity_revision_controls`, `processing_activity_revision_scope_entries`, `processing_activity_revision_vendors` |
| Export · workspace_id | `processing_activity_revisions`, `program_applicability_statements`, `program_control_reviews`, `program_control_revisions`, `program_controls`, `program_governance_cadences`, `program_policies`, `program_policy_control_link_gaps`, `program_policy_control_links` |
| Export · workspace_id | `program_policy_draft_edits`, `program_policy_governance_revisions`, `program_policy_periodic_reviews`, `program_policy_publication_reschedules`, `program_policy_publications`, `program_policy_reviews`, `program_policy_revisions`, `program_policy_submissions` |
| Export · workspace_id | `program_profiles`, `program_responsibility_changes`, `program_risk_acceptance_decisions`, `program_risk_acceptances`, `program_risk_assessment_snapshots`, `program_risk_lifecycle_events`, `program_risk_owner_acceptances`, `program_risk_reviews`, `program_risk_revision_scope_entries` |
| Export · workspace_id | `program_risk_revisions`, `program_risk_scope_entries`, `program_risk_treatment_items`, `program_risks`, `program_scope_entries`, `program_scope_entry_revisions`, `program_scope_first_day_corrections`, `program_scope_periods` |
| Export · workspace_id | `prowler_framework_tag_suggestions`, `prowler_import_settings`, `prowler_scan_findings`, `prowler_scan_imports`, `prowler_scan_scope_assessments`, `qualys_vmdr_check_schedules`, `qualys_vmdr_runs`, `questionnaire_answer_imports`, `questionnaire_answer_replacements`, `questionnaire_answers` |
| Export · workspace_id | `record_comment_files`, `record_comment_mentions`, `record_comments`, `remediation_task_history`, `remediation_tasks`, `removed_connector_check_records`, `render_check_schedules`, `render_connections` |
| Export · workspace_id | `render_runs`, `requirement_applicability_decisions`, `restore_drills`, `review_dispositions`, `review_evidence_receipts`, `review_follow_up_responses`, `review_follow_ups`, `rippling_check_schedules`, `rippling_runs` |
| Export · workspace_id | `risk_assessment_methods`, `risk_assets`, `risk_treatment_controls`, `scim_events`, `scim_groups`, `scim_mapping_history`, `scim_memberships`, `scim_users`, `security_questionnaire_questions` |
| Export · workspace_id | `security_questionnaires`, `sentinelone_check_schedules`, `sentinelone_runs`, `sentry_check_schedules`, `sentry_runs`, `service_accounts`, `signing_confirmations`, `signing_outcomes` |
| Export · workspace_id | `signing_recipients`, `signing_requests`, `signing_views`, `slack_connections`, `slack_runs`, `snowflake_check_schedules`, `snowflake_runs`, `snyk_check_schedules` |
| Export · workspace_id | `snyk_runs` |
| Export · workspace_id | `soc2_document_approvals`, `soc2_document_revisions`, `soc2_document_signed_copies`, `soc2_documents` |
| Export · workspace_id | `sophos_central_check_schedules`, `sophos_central_runs`, `starter_control_updates`, `starter_risk_adoption_entries`, `starter_risk_adoptions`, `supabase_check_schedules`, `supabase_runs`, `system_account_history`, `system_account_reads`, `system_account_sources`, `system_accounts` |
| Export · workspace_id | `tailscale_check_schedules`, `tailscale_runs`, `task_sync_links`, `task_sync_settings`, `tenable_vm_check_schedules`, `tenable_vm_runs`, `terraform_check_schedules`, `terraform_runs`, `test_applicability_decisions`, `test_owners`, `test_settings` |
| Export · workspace_id | `training_audience`, `training_completion_snapshots`, `training_completions`, `training_events`, `training_material_files`, `training_question_versions`, `trainings`, `trust_center_access_request_documents`, `trust_center_access_requests` |
| Export · workspace_id | `trust_center_commitments`, `trust_center_document_downloads`, `trust_center_documents`, `trust_center_faqs`, `trust_center_frameworks`, `trust_center_links`, `trust_center_nda_versions`, `trust_center_policies`, `trust_center_settings` |
| Export · workspace_id | `trust_center_subscribers`, `trust_center_updates`, `vendor_agreements`, `vendor_app_sightings`, `vendor_app_sources`, `vendor_contacts`, `vendor_findings`, `vendor_review_questionnaire_drafts`, `vendor_reviews`, `vendor_revisions` |
| Export · workspace_id | `vendor_section_revisions`, `vendor_signal_changes`, `vendor_signal_domains`, `vendor_suggestion_decisions`, `vendor_transfer_assessments`, `vendors`, `vercel_check_schedules`, `vercel_runs`, `vulnerabilities`, `vulnerability_acceptances` |
| Export · workspace_id | `vulnerability_false_positive_proposals`, `vulnerability_feeds`, `vulnerability_history`, `vulnerability_import_batches`, `vulnerability_policies`, `vulnerability_policy_updates`, `vulnerability_reviewer_selections`, `website_runs`, `website_schedules`, `websites`, `workspace_ai_assistant_access`, `workspace_custom_roles` |
| Export · workspace_id | `workspace_cookie_consent_retention`, `workspace_lifecycle`, `workspace_member_profiles`, `workspace_members`, `workspace_notice_retention`, `workspace_notification_defaults`, `workspace_notification_settings`, `workspace_periods`, `workspace_saml`, `workspace_session_settings`, `workspace_sign_in_providers` |
| Export · workspace_id | `workspace_slack_messages`, `workspace_smtp_config`, `workspace_test_selections`, `zendesk_check_schedules`, `zendesk_runs` |

## Package and custody

Use a distinct `open-compliance-workspace-v1` format. Inside the encrypted
package, write a UTF-8 JSON `manifest`, a `records.ndjson` stream in stable
type and primary-key order, and an optional `evidence.tar` with one regular
file per lowercase SHA-256 digest. Each record has a known type, local
key and typed fields. No SQL, executable restore instructions or source
paths. Reject installation recovery formats in this reader and vice versa.

The manifest binds format, schema revision, workspace ID, job ID,
`backupTakenAt`, `storageMode`, per-type counts, record stream length and
SHA-256, and the sorted digest and length of every external file.
For external storage require `evidenceDigest` over the archive. For inline
storage require no archive or external references. Describe omissions by
category only. There is no `database.dump` or `secretReferences` list.

Write to a private operator-controlled export location outside the web
root and live evidence store. Use a server-generated, create-only job
name. Stream into encrypted staging. Sign the manifest with a dedicated
export signer and encrypt the entire package to the configured recovery
recipient using a reviewed authenticated envelope format. Pin the signer
and recipient independently of the package. Keep the decryption key
offline and separate from the worker and platform key. Refuse missing
configuration. The operator retains a protected receipt binding job,
workspace, ciphertext digest and expiry for offline comparison.

## Job states and audit trail

1. **Queued.** Authorize and lock the workspace, persist the job and
   record its start in one transaction. Allow one outstanding job per
   workspace. A duplicate authorized request returns that job.
2. **Running.** One worker holds a time-limited lease. Capture the
   snapshot, stream the package and verify the stored ciphertext against
   the receipt. Keep it inaccessible to the release process.
3. **Completed.** Under the workspace lock, recheck authority and the
   lease, then commit the receipt, state and completion events together.
   Only committed receipts authorize release. Completion records durable
   storage. A successful restore drill is a separate fact.
4. **Failed.** On any error or expired lease, invalidate the worker and
   commit failure events with the state. Reconcile abandoned jobs after
   an outage. Remove uncommitted objects and partial uploads, retrying
   cleanup until confirmed. A new request gets a new ID and snapshot.

For **each start, completion and failure**, append one workspace Activity
event and one durable deployment log event, including administrator starts
and asynchronous outcomes. Record UTC time, workspace and job IDs,
initiator kind, action, state and a bounded failure code. Keep member
attribution in Activity only. Correlate platform starts with the guard's
`platform_calls` ID. Its HTTP status alone cannot describe job completion.
Never log payloads, object names, secrets, raw errors or links. Enforce
one event per job and transition in each log. If either write fails, roll
back the transition and withhold release. Deployment history survives
workspace deletion.

## Restore drill and acceptance

1. Prepare an isolated, freshly migrated `multi` target at the same
   revision with its own installation identity and keys. Require zero
   workspaces (including `default`), no tenant rows and an empty private
   store. Record the clean system baseline. Keep traffic, sign-in,
   collection, notifications, public sharing and outbound calls off.
2. Match the operator's receipt to the intended workspace and job.
   Authenticate and decrypt offline, verify the pinned signature, then
   validate the schema, counts, lengths, hashes and exact archive member
   list before importing. Stage files in a fresh private store. Load
   records transactionally with constraints enabled. Leave the workspace
   suspended. Discard the isolated target and staging on any failure.
3. Independently enumerate all tables, including children without a
   workspace ID. Compare the delta from the baseline with the approved
   projection, including keys, values, settings and ordered Activity.
   Require exactly one workspace, no orphan or foreign relationship,
   no imported credentials and no unexpected system changes. Compare
   the entire target store with the expected live digest set in both
   directions and rehash every file and inline object.
4. Run [`verify-recovery`](../../apps/api/src/deployment_check/recovery.rs)
   before bootstrap. Require exit 0, `database: current`,
   `transientSignIn: absent`, and `privateEvidence: verified` or
   `not_referenced` only for an empty reference set. Require
   `encryptionSecret: not_referenced` on this clean target before issuing
   new credentials. Encryption warnings can coexist with exit 0. The
   command checks referenced objects but cannot detect extra files or
   prove workspace isolation.
5. Record the receipt digest, result, operator, time and duration outside
   the restored dataset. Keep drills isolated. For cutover, independently
   verify the administrator, establish fresh sign-in and credentials,
   review permissions and explicitly resume services.

For acceptance, seed two synthetic workspaces with overlapping local keys,
a shared person and digest, distinct files, inline evidence, tombstones,
different settings and Activity. Build expected sets from the fixtures
independently of the exporter. Export each direction, including a
suspended source. Inspect the decrypted package **and** restored target
against those sets. Require zero foreign markers and exact equality,
including an empty-evidence case. Repeat with a foreign child, extra
file, missing object, altered manifest and nonempty target. Each must
fail before release or activation.

## Threats and controls

| Threat | Required response |
| --- | --- |
| Stolen platform key or guessed job ID | Separate initiation from custody. Bind status to workspace and reauthorize every read. No caller-selected destination. |
| Cross-workspace join, shared digest or stale permission | Check ownership and object access in the snapshot, then recheck authority at publication. Fail closed on ambiguity. |
| Leaked archive or substituted recipient | Encrypt before storage, restrict storage access, pin keys out of band and audit operator release. A compromised source operator remains a trusted-party risk. |
| Tampering, replay or wrong company | Verify the signature and every digest against the expected job and workspace from an independent receipt. Require explicit operator selection of the recovery point. |
| Malicious archive or resource exhaustion | Bound jobs, bytes, entry counts and time. Reject duplicate keys, unknown types, links, traversal, sparse files and trailing data. Never unpack arbitrary paths. |
| Crash, stale worker or deletion during export | Fence writes by lease, serialize deletion with job transitions and refuse deletion during outstanding work. Reconcile staging before release. |
| Restored access or unintended side effects | Restore offline with fresh identity, disabled integrations and no usable sign-in material. Require explicit cutover. |

## Decisions for the owner's security review

- **Require a completed export before deletion?** Recommend yes for
  ordinary deletion. Preserve the existing 30 continuous days of
  suspension and active legal hold veto in
  [the deletion guard](../../apps/api/migrations/0469_platform_workspaces.sql).
  Under the same lock require an unexpired, available completed copy from
  this suspension. Invalidate it on resume or subsequent changes to
  recoverable business data, including background writes. Exclude export
  bookkeeping from this freshness check. Refuse deletion if freshness
  cannot be proven. Where retention policy forbids a copy, require a
  separately approved and logged erasure procedure, never a platform
  override or a bypass of a hold.
- **Who controls retention and release?** Recommend a finite operator
  policy agreed per workspace before enabling export. Require independent
  recipient verification, log handoff and expiry, and purge expired
  copies and replicas subject to holds. Deleting live rows alone leaves
  this separate copy.
- **How portable should v1 be?** Recommend same-revision, empty-target
  restore only, with fresh credentials even for the same operator.
  Defer merges, remapping and credential transfer. Require review of
  the concrete field inventory, envelope library, key custody and
  recovery procedure before implementation.
