import type { WorkspaceAccess } from "../api";
import type { WorkspaceView } from "./types";

type Grant = NonNullable<WorkspaceAccess["capabilities"]>[number];
export type Capability = Grant["capability"];
type Reach = Grant["reach"];

/** Narrowest first: a wider reach admits whatever a narrower one does, as the API's matrix says. */
const REACH_ORDER = ["assigned_work", "own_controls", "workspace"] as const satisfies readonly Reach[];

/**
 * What the API route each view reads first requires, as the contract publishes it in
 * `x-required-capability`. `tests/capability-views.spec.ts` fails when one differs from the
 * contract, so the web app keeps no permission rule of its own: the member's capabilities come
 * from the session, and the requirement from the route.
 */
export const viewRequirements: Partial<Record<WorkspaceView, { route: string; requires: string }>> = {
  "my-work": { route: "GET /api/my-work", requires: "any_internal_member | reviewer | tester | participant" },
  inbox: { route: "GET /api/me/inbox", requires: "any_internal_member | reviewer | tester | participant" },
  "assigned-policies": { route: "GET /api/policy-acknowledgements", requires: "any_internal_member | reviewer | tester | participant" },
  overview: { route: "GET /api/overview", requires: "contribution:own_controls | reviewer | tester" },
  evidence: { route: "GET /api/check-summaries", requires: "contribution:assigned_work | approval:workspace | reviewer | tester" },
  "evidence-retention": {
    route: "GET /api/retention/overview",
    requires: "privacy:workspace | legal_hold:workspace | program_management:workspace | workspace_administration:workspace",
  },
  github: { route: "GET /api/connectors/github", requires: "workspace_administration:workspace" },
  "google-workspace": { route: "GET /api/connectors/google-workspace/status", requires: "workspace_administration:workspace" },
  "google-cloud": { route: "GET /api/connectors/google-cloud", requires: "workspace_administration:workspace" },
  slack: { route: "GET /api/connectors/slack", requires: "workspace_administration:workspace" },
  "email-domains": { route: "GET /api/email-domains", requires: "workspace_administration:workspace" },
  websites: { route: "GET /api/websites", requires: "workspace_administration:workspace" },
  "task-sync": { route: "GET /api/task-sync-settings", requires: "workspace_administration:workspace" },
  azure: { route: "GET /api/connectors/azure", requires: "workspace_administration:workspace" },
  aws: { route: "GET /api/connectors/aws", requires: "workspace_administration:workspace" },
  entra: { route: "GET /api/connectors/entra", requires: "workspace_administration:workspace" },
  okta: { route: "GET /api/connectors/okta", requires: "workspace_administration:workspace" },
  rippling: { route: "GET /api/connectors/rippling", requires: "workspace_administration:workspace" },
  jumpcloud: { route: "GET /api/connectors/jumpcloud", requires: "workspace_administration:workspace" },
  supabase: { route: "GET /api/connectors/supabase", requires: "workspace_administration:workspace" },
  vercel: { route: "GET /api/connectors/vercel", requires: "workspace_administration:workspace" },
  cloudflare: { route: "GET /api/connectors/cloudflare", requires: "workspace_administration:workspace" },
  netlify: { route: "GET /api/connectors/netlify", requires: "workspace_administration:workspace" },
  render: { route: "GET /api/connectors/render", requires: "workspace_administration:workspace" },
  digitalocean: { route: "GET /api/connectors/digitalocean", requires: "workspace_administration:workspace" },
  "mongodb-atlas": { route: "GET /api/connectors/mongodb-atlas", requires: "workspace_administration:workspace" },
  intune: { route: "GET /api/connectors/intune", requires: "workspace_administration:workspace" },
  "jamf-pro": { route: "GET /api/connectors/jamf-pro", requires: "workspace_administration:workspace" },
  kandji: { route: "GET /api/connectors/kandji", requires: "workspace_administration:workspace" },
  "azure-devops": { route: "GET /api/connectors/azure-devops", requires: "workspace_administration:workspace" },
  bitbucket: { route: "GET /api/connectors/bitbucket", requires: "workspace_administration:workspace" },
  gitlab: { route: "GET /api/connectors/gitlab", requires: "workspace_administration:workspace" },
  "crowdstrike-falcon": { route: "GET /api/connectors/crowdstrike-falcon", requires: "workspace_administration:workspace" },
  "microsoft-defender-endpoint": { route: "GET /api/connectors/microsoft-defender-endpoint", requires: "workspace_administration:workspace" },
  datadog: { route: "GET /api/connectors/datadog", requires: "workspace_administration:workspace" },
  knowbe4: { route: "GET /api/connectors/knowbe4", requires: "workspace_administration:workspace" },
  onepassword: { route: "GET /api/connectors/onepassword", requires: "workspace_administration:workspace" },
  pagerduty: { route: "GET /api/connectors/pagerduty", requires: "workspace_administration:workspace" },
  bamboohr: { route: "GET /api/connectors/bamboohr", requires: "workspace_administration:workspace" },
  deel: { route: "GET /api/connectors/deel", requires: "workspace_administration:workspace" },
  jira: { route: "GET /api/connectors/jira", requires: "workspace_administration:workspace" },
  linear: { route: "GET /api/connectors/linear", requires: "workspace_administration:workspace" },
  snyk: { route: "GET /api/connectors/snyk", requires: "workspace_administration:workspace" },
  fleet: { route: "GET /api/connectors/fleet", requires: "workspace_administration:workspace" },
  personio: { route: "GET /api/connectors/personio", requires: "workspace_administration:workspace" },
  hibob: { route: "GET /api/connectors/hibob", requires: "workspace_administration:workspace" },
  auth0: { route: "GET /api/connectors/auth0", requires: "workspace_administration:workspace" },
  tailscale: { route: "GET /api/connectors/tailscale", requires: "workspace_administration:workspace" },
  sentinelone: { route: "GET /api/connectors/sentinelone", requires: "workspace_administration:workspace" },
  oci: { route: "GET /api/connectors/oci", requires: "workspace_administration:workspace" },
  anthropic: { route: "GET /api/connectors/anthropic", requires: "workspace_administration:workspace" },
  openai: { route: "GET /api/connectors/openai", requires: "workspace_administration:workspace" },
  clerk: { route: "GET /api/connectors/clerk", requires: "workspace_administration:workspace" },
  doppler: { route: "GET /api/connectors/doppler", requires: "workspace_administration:workspace" },
  hetzner: { route: "GET /api/connectors/hetzner", requires: "workspace_administration:workspace" },
  terraform: { route: "GET /api/connectors/terraform", requires: "workspace_administration:workspace" },
  kubernetes: { route: "GET /api/connectors/kubernetes", requires: "workspace_administration:workspace" },
  sentry: { route: "GET /api/connectors/sentry", requires: "workspace_administration:workspace" },
  posthog: { route: "GET /api/connectors/posthog", requires: "workspace_administration:workspace" },
  notion: { route: "GET /api/connectors/notion", requires: "workspace_administration:workspace" },
  confluence: { route: "GET /api/connectors/confluence", requires: "workspace_administration:workspace" },
  zendesk: { route: "GET /api/connectors/zendesk", requires: "workspace_administration:workspace" },
  "sophos-central": { route: "GET /api/connectors/sophos-central", requires: "workspace_administration:workspace" },
  snowflake: { route: "GET /api/connectors/snowflake", requires: "workspace_administration:workspace" },
  "tenable-vm": { route: "GET /api/connectors/tenable-vm", requires: "workspace_administration:workspace" },
  "qualys-vmdr": { route: "GET /api/connectors/qualys-vmdr", requires: "workspace_administration:workspace" },
  "people-joins": { route: "GET /api/people-joins", requires: "workspace_administration:workspace" },
  connectors: { route: "GET /api/connectors/inventory", requires: "workspace_administration:workspace" },
  "connector-coverage": {
    route: "GET /api/connector-coverage", requires: "workspace_administration:workspace | program_management:workspace",
  },
  assets: { route: "GET /api/assets", requires: "workspace_administration:workspace | program_management:workspace" },
  tests: { route: "GET /api/test-catalog", requires: "contribution:own_controls | test_settings:workspace | reviewer" },
  "prowler-scans": {
    route: "GET /api/prowler-imports",
    requires: "workspace_administration:workspace | program_management:workspace | contribution:own_controls",
  },
  engagements: { route: "GET /api/audit-engagements", requires: "program_management:workspace | reviewer" },
  findings: { route: "GET /api/external-findings", requires: "program_management:workspace | tester" },
  "internal-audits": { route: "GET /api/nonconformities", requires: "contribution:assigned_work | reviewer" },
  "access-reviews": { route: "GET /api/access-reviews", requires: "any_internal_member" },
  questionnaires: { route: "GET /api/security-questionnaires", requires: "program_management:workspace" },
  trends: { route: "GET /api/workspace/trends", requires: "program_management:workspace" },
  "soc2-documents": { route: "GET /api/soc2-documents", requires: "program_management:workspace | approval:workspace" },
  controls: { route: "GET /api/controls", requires: "contribution:own_controls" },
  "program-scope": { route: "GET /api/program/scope", requires: "program_management:workspace" },
  responsibilities: { route: "GET /api/program/responsibilities", requires: "program_management:workspace" },
  "program-profile": { route: "GET /api/program/profile", requires: "program_management:workspace" },
  governance: { route: "GET /api/governance", requires: "program_management:workspace | reviewer" },
  "risk-register": { route: "GET /api/program/risks", requires: "any_internal_member" },
  people: { route: "GET /api/program/people", requires: "program_management:workspace" },
  incidents: { route: "GET /api/incidents", requires: "program_management:workspace | reviewer" },
  vendors: { route: "GET /api/vendors", requires: "program_management:workspace | approval:workspace | reviewer" },
  changes: { route: "GET /api/changes", requires: "program_management:workspace | approval:workspace | participant | reviewer" },
  "applicability-statements": { route: "GET /api/program/applicability-statements", requires: "program_management:workspace" },
  policies: { route: "GET /api/program/policies", requires: "program_management:workspace | approval:workspace" },
  // An approver without program management opens only the ISO 27001 records they sign here.
  frameworks: { route: "GET /api/iso-27001/soa-versions", requires: "program_management:workspace | approval:workspace" },
  "iso27001-isms": { route: "GET /api/iso-27001/readiness", requires: "program_management:workspace" },
  "hipaa-risk-assessment": { route: "GET /api/hipaa-sra/assessments", requires: "program_management:workspace" },
  members: { route: "GET /api/members", requires: "workspace_administration:workspace" },
  "scim": { route: "GET /api/workspace/scim", requires: "workspace_administration:workspace" },
  "api-tokens": { route: "GET /api/api-tokens", requires: "workspace_administration:workspace" },
  "ai-assistants": { route: "GET /api/ai-assistant", requires: "any_internal_member | reviewer | tester | participant" },
  activity: { route: "GET /api/workspace/activity", requires: "workspace_administration:workspace" },
  notifications: {
    route: "GET /api/me/notifications/preferences", requires: "any_internal_member | reviewer | tester | participant",
  },
  migrations: { route: "GET /api/migrations", requires: "program_management:workspace" },
  "setup-check": { route: "GET /api/workspace/setup-check", requires: "workspace_administration:workspace" },
  "cookie-banner": { route: "GET /api/cookie-banner", requires: "program_management:workspace" },
  "dpias": { route: "GET /api/privacy-assessments", requires: "program_management:workspace | reviewer" },
  "transfer-assessments": { route: "GET /api/privacy-assessments", requires: "program_management:workspace | reviewer" },
  "processing-activities": { route: "GET /api/processing-activities", requires: "program_management:workspace" },
  "data-subject-requests": {
    route: "GET /api/data-subject-requests",
    requires: "privacy:workspace | program_management:workspace | workspace_administration:workspace | contribution:own_controls | reviewer",
  },
  vulnerabilities: { route: "GET /api/vulnerabilities", requires: "program_management:workspace | approval:workspace | reviewer" },
  "trust-center": { route: "GET /api/trust-center", requires: "program_management:workspace" },
};

/** What creating a control requires: `POST /api/controls`. */
export const CREATE_CONTROL_REQUIRES = "program_management:workspace";

/** What the whole team's queue on My work requires, and with it assigning a task. */
export const TEAM_QUEUE_REQUIRES = "program_management:workspace";

/** What adopting starter controls requires: `POST /api/starter-controls/adoptions`. */
export const ADOPT_STARTER_CONTROLS_REQUIRES = "program_management:workspace";

/** Mapping a control to a framework's requirement, and deciding about a suggested one. */
export const MAP_CONTROL_REQUIRES = "program_management:workspace";

/**
 * What changing a control requires: `POST /api/controls/{id}/revisions`, adding evidence to it
 * (`evidence-links`, `manual-evidence`, `prowler-evidence`, `document-pins`, `evidence-items`),
 * requesting evidence and reviewing submissions on it (`evidence-requests`,
 * `evidence-requests/{evidence_request_id}/review`), and recording its reviews and setting its
 * review interval (`reviews`, `review-interval`).
 */
export const CHANGE_CONTROL_REQUIRES = "contribution:own_controls";

/**
 * What managing a control across the program requires: mapping it to a framework or a scope entry,
 * or reassigning an evidence request (`POST /api/controls/{id}/framework-references`, `scope-links`,
 * and `evidence-requests/{evidence_request_id}/reassign`).
 */
export const MANAGE_CONTROL_REQUIRES = "program_management:workspace";

/** What starting an access review and signing one off require: `POST /api/access-reviews` and `POST /api/access-reviews/{id}/sign-off`. */
export const MANAGE_ACCESS_REVIEWS_REQUIRES = "program_management:workspace";

/** What reading the starter vendor catalog requires: `GET /api/vendors/catalog`, the same as adding a vendor. */
export const READ_VENDOR_CATALOG_REQUIRES = "program_management:workspace";

/** What recording and managing incidents requires: `POST /api/incidents` and all incident write routes. */
export const MANAGE_INCIDENTS_REQUIRES = "program_management:workspace";

/** What approving a DPIA screening override or DPIA record requires: `POST /api/processing-activities/{id}/dpia/screenings` and `POST /api/processing-activities/{id}/dpia/records`. */
export const DPIA_APPROVAL_REQUIRES = "program_management:workspace";

/**
 * What each section a view shows beside its first read requires, as the contract names the route
 * the section reads or writes first. A member whose capabilities do not reach a section never sees
 * it, so it never reads. `tests/capability-views.spec.ts` pins each one to the contract.
 */
export const sectionRequirements = {
  frameworkCounts: { route: "GET /api/framework-packs", requires: "program_management:workspace" },
  setupChecklist: { route: "GET /api/workspace/setup-checklist", requires: "program_management:workspace" },
  aiDrafting: { route: "GET /api/ai-drafting/settings", requires: "workspace_administration:workspace" },
  draftingAvailability: { route: "GET /api/ai-drafting/availability", requires: "program_management:workspace" },
  workspaceLanguage: { route: "PUT /api/workspace/language", requires: "workspace_administration:workspace" },
  renameWorkspace: { route: "PUT /api/workspace/name", requires: "workspace_administration:workspace" },
  aiAssistantAccess: { route: "PUT /api/ai-assistant", requires: "workspace_administration:workspace" },
  notificationChannels: { route: "GET /api/notifications", requires: "workspace_administration:workspace" },
  notificationDefaults: { route: "GET /api/notifications/defaults", requires: "workspace_administration:workspace" },
  githubRemediations: { route: "GET /api/remediations/github", requires: "program_management:workspace" },
  githubSchedule: {
    route: "GET /api/connectors/github/schedule", requires: "workspace_administration:workspace | program_management:workspace",
  },
  githubCoverage: {
    route: "GET /api/connectors/github/coverage", requires: "workspace_administration:workspace | program_management:workspace",
  },
  changeGitHubSchedule: { route: "POST /api/connectors/github/schedule", requires: "workspace_administration:workspace" },
  backfillGitHubWindow: { route: "POST /api/connectors/github/window", requires: "workspace_administration:workspace" },
  evidenceRegister: { route: "GET /api/workspace/evidence-requests", requires: "program_management:workspace" },
  scopedControlEvidence: { route: "GET /api/program/scope", requires: "program_management:workspace" },
  policyTemplates: { route: "GET /api/program/policies/templates", requires: "program_management:workspace" },
  managePolicies: { route: "POST /api/program/policies", requires: "program_management:workspace" },
  reviewPolicy: { route: "POST /api/program/policies/{id}/revisions/{revision}/review", requires: "approval:workspace" },
  publishPolicy: { route: "POST /api/program/policies/{id}/revisions/{revision}/publish", requires: "approval:workspace" },
  policyExceptions: { route: "GET /api/program/policies/{id}/exceptions", requires: "program_management:workspace | approval:workspace" },
  proposePolicyException: { route: "POST /api/program/policies/{id}/exceptions", requires: "program_management:workspace" },
  decidePolicyException: { route: "POST /api/program/policies/{id}/exceptions/{exception_id}/decision", requires: "approval:workspace" },
  /** Beside managing the program: withdrawing what another member proposed. */
  administerWorkspace: { route: "GET /api/members", requires: "workspace_administration:workspace" },
  manageVendors: { route: "POST /api/vendors", requires: "program_management:workspace" },
  approveVendor: { route: "POST /api/vendors/{id}/approval", requires: "approval:workspace" },
  remediationTasks: { route: "GET /api/remediations", requires: "contribution:assigned_work" },
  checkDrafts: { route: "GET /api/checks/{id}/drafts", requires: "program_management:workspace" },
  assignRemediation: { route: "POST /api/remediations", requires: "program_management:workspace" },
  verifyRemediation: { route: "POST /api/remediations/{id}/verify", requires: "program_management:workspace" },
  assignableMembers: { route: "GET /api/workspace/members", requires: "contribution:own_controls" },
  evidenceDocuments: { route: "GET /api/documents", requires: "contribution:own_controls" },
  exportCheck: { route: "POST /api/checks/{id}/export", requires: "contribution:own_controls | reviewer | tester" },
  connectorRecord: { route: "POST /api/checks/{id}/connector-record", requires: "contribution:own_controls | reviewer | tester" },
  receiptControlLinks: {
    route: "GET /api/checks/{id}/review/revisions/{digest}/control-links", requires: "contribution:own_controls",
  },
  controlEvidence: { route: "GET /api/controls/{id}/manual-evidence", requires: "contribution:own_controls" },
  exceptionReadiness: { route: "GET /api/workspace/readiness/exceptions", requires: "program_management:workspace" },
  proposeException: { route: "POST /api/checks/{id}/exceptions", requires: "program_management:workspace" },
  decideException: { route: "POST /api/checks/{id}/exceptions/{exception_id}/decision", requires: "approval:workspace" },
  proposeRiskAcceptance: { route: "POST /api/program/risks/{id}/acceptances", requires: "program_management:workspace" },
  decideRiskAcceptance: {
    route: "POST /api/program/risks/{id}/acceptances/{acceptance_id}/decision", requires: "approval:workspace",
  },
  manageRisks: { route: "POST /api/program/risks", requires: "program_management:workspace" },
  riskVendorFindings: { route: "GET /api/program/risks/{id}/vendor-findings", requires: "program_management:workspace" },
  riskAssets: { route: "GET /api/program/risks/{id}/assets", requires: "program_management:workspace" },
  riskHistory: { route: "GET /api/program/risks/{id}/revisions", requires: "program_management:workspace" },
  manageVulnerabilities: { route: "POST /api/vulnerabilities", requires: "program_management:workspace" },
  decideVulnerabilityAcceptance: {
    route: "POST /api/vulnerabilities/{id}/acceptances/{acceptance_id}/decision", requires: "approval:workspace",
  },
  linkRetest: { route: "POST /api/checks/{id}/exceptions/{exception_id}/retest", requires: "program_management:workspace" },
  changeTestSettings: {
    route: "PUT /api/test-catalog/{ruleId}/settings/{parameter}", requires: "test_settings:workspace",
  },
  changeTestOwner: {
    route: "PUT /api/test-catalog/{ruleId}/owner", requires: "program_management:workspace",
  },
  decideApplicability: { route: "PUT /api/test-catalog/{ruleId}/applicability", requires: "approval:workspace" },
  decideAssetTests: { route: "PUT /api/assets/{id}/tests", requires: "program_management:workspace & approval:workspace" },
  chooseFrameworkLevel: {
    route: "PUT /api/framework-packs/{origin}/{framework}/{edition}/level",
    requires: "program_management:workspace & approval:workspace",
  },
  decideRequirementApplicability: {
    route: "PUT /api/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/applicability",
    requires: "program_management:workspace & approval:workspace",
  },
  testTicket: { route: "GET /api/test-catalog/{ruleId}/ticket", requires: "contribution:own_controls" },
  openTicket: { route: "POST /api/test-catalog/{ruleId}/ticket", requires: "program_management:workspace" },
  respondToFollowUp: {
    route: "POST /api/checks/{id}/review/follow-ups/{followUpId}/responses", requires: "program_management:workspace",
  },
  uploadTokenControls: {
    route: "GET /api/api-tokens/upload-targets/controls",
    requires: "workspace_administration:workspace & contribution:own_controls",
  },
  uploadTokenEvidenceRequests: {
    route: "GET /api/api-tokens/upload-targets/evidence-requests",
    requires: "workspace_administration:workspace & contribution:assigned_work",
  },
  governanceCadence: { route: "GET /api/governance/cadence", requires: "program_management:workspace" },
  internalAuditsRegister: { route: "GET /api/internal-audits", requires: "program_management:workspace | reviewer" },
  managementReviewsRegister: {
    route: "GET /api/management-reviews",
    requires: "program_management:workspace | reviewer",
  },
  manageGovernance: { route: "POST /api/internal-audits", requires: "program_management:workspace" },
  updateNonconformity: { route: "POST /api/nonconformities/{id}/revisions", requires: "contribution:assigned_work" },
  customRulesList: {
    route: "GET /api/custom-rules",
    requires: "workspace_administration:workspace | program_management:workspace",
  },
  manageProwlerImports: {
    route: "POST /api/prowler-imports",
    requires: "workspace_administration:workspace | program_management:workspace",
  },
  decideProwlerSuggestions: {
    route: "POST /api/prowler-imports/{id}/framework-suggestions/{suggestion_id}/decision",
    requires: "program_management:workspace",
  },
  recordRetentionStatus: {
    route: "GET /api/retention/records/{evidence_class}/{record_id}/status",
    requires: "privacy:workspace | legal_hold:workspace | program_management:workspace | workspace_administration:workspace",
  },
  configureRetention: {
    route: "PUT /api/retention/rules/{evidence_class}",
    requires: "privacy:workspace",
  },
  runRetention: {
    route: "POST /api/retention/run",
    requires: "privacy:workspace",
  },
  manageLegalHolds: {
    route: "POST /api/retention/legal-holds",
    requires: "legal_hold:workspace",
  },
  releaseLegalHold: {
    route: "POST /api/retention/legal-holds/{id}/release",
    requires: "legal_hold:workspace",
  },
  reassignControlOwners: {
    route: "POST /api/controls/reassign-owner",
    requires: "program_management:workspace",
  },
  reassignPolicyOwners: {
    route: "POST /api/program/policies/reassign-owner",
    requires: "program_management:workspace",
  },
  reassignRiskOwners: {
    route: "POST /api/program/risks/reassign-owner",
    requires: "program_management:workspace",
  },
  reassignVendorOwners: {
    route: "POST /api/vendors/reassign-owner",
    requires: "program_management:workspace",
  },
  reassignIncidentOwners: {
    route: "POST /api/incidents/reassign-owner",
    requires: "program_management:workspace",
  },
  reassignVulnerabilityOwners: {
    route: "POST /api/vulnerabilities/reassign-owner",
    requires: "program_management:workspace",
  },
  changeVulnerabilityStatuses: {
    route: "POST /api/vulnerabilities/change-status",
    requires: "program_management:workspace",
  },
  manageIsmsRegisters: {
    route: "POST /api/iso-27001/registers",
    requires: "program_management:workspace",
  },
  manageIso27001Soa: {
    route: "POST /api/iso-27001/soa-versions",
    requires: "program_management:workspace",
  },
  approveIso27001Soa: {
    route: "POST /api/iso-27001/soa-versions/{id}/approve",
    requires: "approval:workspace",
  },
  approveIsmsRegister: {
    route: "POST /api/iso-27001/registers/approvals",
    requires: "approval:workspace",
  },
  manageSoc2Documents: {
    route: "POST /api/soc2-documents",
    requires: "program_management:workspace",
  },
  approveSoc2Document: {
    route: "POST /api/soc2-documents/{id}/approval",
    requires: "approval:workspace",
  },
  manageRiskAssessment: {
    route: "PUT /api/program/risks/method",
    requires: "program_management:workspace",
  },
  manageIsmsObjectives: {
    route: "POST /api/iso-27001/objectives",
    requires: "program_management:workspace",
  },
  vendorReviewQuestions: {
    route: "GET /api/vendors/{id}/review-questions",
    requires: "program_management:workspace",
  },
  installationIdentity: {
    route: "GET /api/installation/identity",
    requires: "workspace_administration:workspace",
  },
  restoreDrills: {
    route: "GET /api/recovery/drills",
    requires: "workspace_administration:workspace",
  },
  attachRestoreDrill: {
    route: "POST /api/controls/{id}/restore-drills",
    requires: "workspace_administration:workspace & contribution:own_controls",
  },
} as const satisfies Record<string, { route: string; requires: string }>;

export type Section = keyof typeof sectionRequirements;

/** Whether the member may add, change or close memberships, which a page embedded in another site never does. */
export function canChangeMembers(access: WorkspaceAccess): boolean {
  return !access.embeddedOrigin && meets(access, "workspace_administration:workspace");
}

/**
 * Whether the member may change how people sign in and are provisioned: the SAML connection, the sign-in providers,
 * SCIM tokens and the server that sends the sign-in links. A custom role never stands in for the Administrator preset.
 */
export function canManageSignIn(access: WorkspaceAccess): boolean {
  return !access.embeddedOrigin && meets(access, "administrator_preset");
}

/**
 * Whether an internal member's capabilities, as the session serves them, meet a requirement
 * the contract names: any of its ` | ` alternatives, where each alternative may require every
 * ` & ` clause it joins. External roles in it never admit an internal member, and external members
 * keep their own role rules, so only `any_internal_member` and capability clauses are answered
 * here, with `administrator_preset` for the preset itself. A session without capabilities hides nothing and leaves the refusal to the API.
 */
export function meets(access: WorkspaceAccess, requires: string): boolean {
  if (access.role !== "operator") return false;
  const held = access.capabilities;
  return requires.split(" | ").some((alternative) =>
    alternative.split(" & ").every((clause) => {
      if (clause === "any_internal_member") return true;
      if (clause === "administrator_preset") return access.presets === undefined || access.presets.includes("administrator");
      const [capability, reach] = clause.split(":");
      if (reach === undefined) return false;
      if (held === undefined) return true;
      const needed = REACH_ORDER.indexOf(reach as Reach);
      return held.some((grant) => grant.capability === capability && REACH_ORDER.indexOf(grant.reach) >= needed);
    }));
}

/** An internal member whose capabilities do not reach the view's first read. */
export function lacksViewCapability(access: WorkspaceAccess, view: WorkspaceView): boolean {
  const requirement = viewRequirements[view];
  return access.role === "operator" && requirement !== undefined && !meets(access, requirement.requires);
}

/**
 * Whether the member may change this control. A reach short of the workspace changes only the
 * controls the member owns, as the API's refusal of another owner's control says.
 */
export function changesControl(access: WorkspaceAccess, control: { ownerMemberId: string }): boolean {
  if (!meets(access, CHANGE_CONTROL_REQUIRES)) return false;
  return changesEveryControl(access) || control.ownerMemberId === access.memberId;
}

/** Whether the member may change every control of the workspace, not only the ones they own. */
export function changesEveryControl(access: WorkspaceAccess): boolean {
  const [capability] = CHANGE_CONTROL_REQUIRES.split(":");
  return meets(access, `${capability}:workspace`);
}

/**
 * Whether an internal member reaches a section of a view. External members keep their own role
 * rules, so this answers only for an internal member.
 */
export function reachesSection(access: WorkspaceAccess, section: Section): boolean {
  return meets(access, sectionRequirements[section].requires);
}
