import { SETUP_PHASES } from "./home/setupPhases";
import { i18n } from "./i18n";
import { PendingConnectorsFrame } from "./connectors/ConnectorsShell";
import { providerDisplay } from "./connectors/providerDisplay";
import { isSettingsView } from "./settings/sections";
import { parseEvidenceRoute } from "./evidence/route";
import { EvidenceSections } from "./evidence-documents/EvidenceSections";
import { EntryPendingFrame, Page, type PageType } from "./ui/layout";
import {
  EntryPendingSkeleton,
  FacetSkeleton,
  PageSkeleton,
  type HeaderActionSkeleton,
  type OverviewSkeletonLayout,
  type PageSkeletonKind,
  type RegisterToolbarSkeleton,
  type SettingsSkeletonLayout,
} from "./ui/states/PageSkeleton";
import { useOptionalWorkspaceRoute } from "./routes/workspaceRouteContext";
import { MANAGE_INCIDENTS_REQUIRES, meets, reachesSection } from "./workspace-session/capabilities";
import { signedInHint } from "./workspace-session/sessionHint";
import type { WorkspaceView } from "./workspace-session/types";

const t = i18n.getFixedT(null, "shell-home");

const labels: Record<WorkspaceView, string> = {
  get overview() { return t("loading.loadingWorkspaceOverview"); },
  get evidence() { return t("loading.loadingEvidence"); },
  get "evidence-retention"() { return t("loading.loadingEvidenceRetention"); },
  get engagements() { return t("loading.loadingAuditEngagements"); },
  get findings() { return t("loading.loadingExternalFindings"); },
  get "internal-audits"() { return t("loading.loadingInternalAudits"); },
  get "access-reviews"() { return t("loading.loadingAccessReviews"); },
  get questionnaires() { return t("loading.loadingSecurityQuestionnaires"); },
  get trends() { return t("loading.loadingTrends"); },
  get "soc2-documents"() { return t("loading.loadingSoc2Documents"); },
  get controls() { return t("loading.loadingControls"); },
  get "program-scope"() { return t("loading.loadingProgramScope"); },
  get responsibilities() { return t("loading.loadingResponsibilities"); },
  get "program-profile"() { return t("loading.loadingTheCompanyProfile"); },
  get governance() { return i18n.t("governance.loading"); },
  get "risk-register"() { return t("loading.loadingRiskRegister"); },
  get people() { return t("loading.loadingPeople"); },
  get incidents() { return t("loading.loadingIncidents"); },
  get vendors() { return t("loading.loadingVendors"); },
  get changes() { return t("loading.loadingChanges"); },
  get "applicability-statements"() { return t("loading.loadingApplicabilityStatements"); },
  get policies() { return t("loading.loadingPolicies"); },
  get frameworks() { return t("loading.loadingFrameworks"); },
  get "iso27001-isms"() { return t("loading.loadingISO27001ISMS"); },
  get "hipaa-risk-assessment"() { return t("loading.loadingHIPAARiskAssessments"); },
  get tests() { return t("loading.loadingTests"); },
  get "prowler-scans"() { return t("loading.loadingProwlerScans"); },
  get "task-sync"() { return t("loading.loadingTaskSync"); },
  get "assigned-policies"() { return t("loading.loadingAssignedPolicies"); },
  get members() { return t("loading.loadingMembers"); },
  get scim() { return i18n.t("scim:loading"); },
  get "api-tokens"() { return t("loading.loadingAPITokens"); },
  get "ai-assistants"() { return t("loading.loadingAIAssistants"); },
  get "my-work"() { return t("loading.loadingMyWork"); },
  get inbox() { return t("loading.loadingYourInbox"); },
  get activity() { return t("loading.loadingWorkspaceActivity"); },
  get github() { return t("loading.loadingGitHubConnection"); },
  get "google-workspace"() { return t("loading.loadingGoogleWorkspace"); },
  get "google-cloud"() { return t("loading.loadingGoogleCloud"); },
  get slack() { return t("loading.loadingSlack"); },
  get "email-domains"() { return t("loading.loadingEmailDomains"); },
  get websites() { return t("loading.loadingWebsites"); },
  get azure() { return t("loading.loadingAzureConnection"); },
  get aws() { return t("loading.loadingTheAWSAccount"); },
  get entra() { return t("loading.loadingMicrosoftEntraID"); },
  get okta() { return t("loading.loadingTheOktaConnection"); },
  get rippling() { return t("loading.loadingTheRipplingConnection"); },
  get jumpcloud() { return t("loading.loadingTheJumpCloudConnection"); },
  get supabase() { return t("loading.loadingTheSupabaseConnection"); },
  get vercel() { return t("loading.loadingTheVercelConnection"); },
  get cloudflare() { return t("loading.loadingTheCloudflareConnection"); },
  get netlify() { return t("loading.loadingTheNetlifyConnection"); },
  get render() { return t("loading.loadingTheRenderConnection"); },
  get digitalocean() { return t("loading.loadingTheDigitalOceanConnection"); },
  get "mongodb-atlas"() { return t("loading.loadingTheMongoDBAtlasConnection"); },
  get intune() { return t("loading.loadingMicrosoftIntune"); },
  get "jamf-pro"() { return t("loading.loadingJamfPro"); },
  get kandji() { return t("loading.loadingKandjiIru"); },
  get "azure-devops"() { return t("loading.loadingTheAzureDevOpsConnection"); },
  get bitbucket() { return t("loading.loadingTheBitbucketCloudConnection"); },
  get gitlab() { return t("loading.loadingTheGitLabConnection"); },
  get "crowdstrike-falcon"() { return t("loading.loadingCrowdStrikeFalcon"); },
  get "microsoft-defender-endpoint"() { return t("loading.loadingMicrosoftDefenderForEndpoint"); },
  get datadog() { return t("loading.loadingDatadog"); },
  get knowbe4() { return t("loading.loadingKnowBe4"); },
  get onepassword() { return t("loading.loading1Password"); },
  get pagerduty() { return t("loading.loadingPagerDuty"); },
  get bamboohr() { return t("loading.loadingTheBambooHRConnection"); },
  get deel() { return t("loading.loadingTheDeelConnection"); },
  get jira() { return t("loading.loadingJiraCloud"); },
  get linear() { return t("loading.loadingLinear"); },
  get snyk() { return t("loading.loadingSnyk"); },
  get fleet() { return t("loading.fleet"); },
  get personio() { return t("loading.personio"); },
  get hibob() { return t("loading.hibob"); },
  get auth0() { return t("loading.auth0"); },
  get tailscale() { return t("loading.tailscale"); },
  get sentinelone() { return t("loading.sentinelone"); },
  get oci() { return t("loading.oci"); },
  get anthropic() { return t("loading.anthropic"); },
  get openai() { return t("loading.openai"); },
  get clerk() { return t("loading.clerk"); },
  get doppler() { return t("loading.doppler"); },
  get hetzner() { return t("loading.hetzner"); },
  get terraform() { return t("loading.terraform"); },
  get kubernetes() { return t("loading.kubernetes"); },
  get sentry() { return t("loading.sentry"); },
  get posthog() { return t("loading.posthog"); },
  get notion() { return t("loading.notion"); },
  get confluence() { return t("loading.confluence"); },
  get zendesk() { return t("loading.zendesk"); },
  get "sophos-central"() { return t("loading.sophosCentral"); },
  get snowflake() { return t("loading.snowflake"); },
  get "tenable-vm"() { return t("loading.tenableVm"); },
  get "qualys-vmdr"() { return t("loading.qualysVmdr"); },
  get "people-joins"() { return t("loading.loadingPeopleJoins"); },
  get "setup-check"() { return t("loading.runningTheSetupCheck"); },
  get migrations() { return t("loading.loadingImports"); },
  get connectors() { return t("loading.loadingConnectors"); },
  get notifications() { return t("loading.loadingNotifications"); },
  get "connector-coverage"() { return t("loading.loadingConnectorCoverage"); },
  get assets() { return t("loading.loadingAssets"); },
  get "cookie-banner"() { return i18n.t("cookies.loading"); },
  get "dpias"() { return t("loading.dpiaAssessments"); },
  get "transfer-assessments"() { return t("loading.transferAssessments"); },
  get "processing-activities"() { return t("loading.loadingProcessingActivities"); },
  get "data-subject-requests"() { return t("loading.loadingDataSubjectRequests"); },
  get vulnerabilities() { return t("loading.loadingVulnerabilities"); },
  get "trust-center"() { return t("loading.loadingTrustCenter"); },
  get settings() { return t("loading.loadingSettings"); },
  get privacy() { return t("loading.loadingPrivacy"); },
  get audits() { return t("loading.loadingAudits"); },
};

type SkeletonLayout = {
  kind: PageSkeletonKind;
  /** A list whose length is known (a fixed set of settings rows, every connector); otherwise rows fill the window. */
  rows?: number;
  /**
   * The register's filter row: view tabs with search and filters on one line (the default), view tabs only, filters
   * only, a body search, tabs above a count, or none. A view inside an area shell (Connectors, Audits, Privacy) has its tab row from the shell already.
   */
  toolbar?: RegisterToolbarSkeleton;
  filters?: number;
  overview?: OverviewSkeletonLayout;
  settings?: SettingsSkeletonLayout;
  /** A settings page under area tabs, which the area shell may not have drawn yet. */
  awaitsAreaTabs?: boolean;
  /** Its records open with a summary line (a processing purpose, a privacy request's description). */
  recordSummary?: boolean;
  /** A record of the view opens with its `OutcomePanel`. */
  recordOutcome?: boolean;
  /**
   * The header actions its screen adds itself once loaded, in order; the shell's own actions need no placeholder.
   * `manager` holds what a member who manages the programme gets, `everyone` what any other member gets (nothing when absent).
   */
  headerActions?: { manager: readonly HeaderActionSkeleton[]; everyone?: readonly HeaderActionSkeleton[] };
};

/** Each view's companion skeleton: its page type, and the filter row and rows its loaded page draws (DESIGN.md 4.5). */
const skeletonKind: Record<WorkspaceView, SkeletonLayout> = {
  overview: { kind: "dashboard" },
  evidence: { kind: "register", toolbar: "tabs" },
  "evidence-retention": { kind: "register", rows: 4, toolbar: "tabs-count" },
  engagements: { kind: "register" },
  findings: { kind: "register" },
  "internal-audits": { kind: "register" },
  "access-reviews": { kind: "register", toolbar: "tabs" },
  questionnaires: { kind: "register" },
  trends: { kind: "dashboard" },
  "soc2-documents": { kind: "register" },
  controls: { kind: "register", filters: 3, recordSummary: true },
  "program-scope": { kind: "register", filters: 1, toolbar: "filters" },
  responsibilities: { kind: "register", toolbar: "none" },
  "program-profile": { kind: "settings", settings: "steps" },
  governance: { kind: "register" },
  "risk-register": { kind: "register", filters: 4, recordOutcome: true, headerActions: { manager: ["secondary", "icon", "primary"] } },
  people: { kind: "register", toolbar: "tabs" },
  incidents: { kind: "register", recordSummary: true, headerActions: { manager: ["icon", "primary"] } },
  vendors: { kind: "register", recordOutcome: true },
  changes: { kind: "register", toolbar: "filters", recordSummary: true, recordOutcome: true },
  "applicability-statements": { kind: "register" },
  policies: { kind: "register", recordOutcome: true, headerActions: { manager: ["secondary", "icon", "primary"], everyone: ["icon"] } },
  "assigned-policies": { kind: "register" },
  members: { kind: "register", toolbar: "body-search" },
  scim: { kind: "register", rows: 3, toolbar: "none" },
  "api-tokens": { kind: "register", rows: 3, toolbar: "none" },
  "ai-assistants": { kind: "register", rows: 2, toolbar: "none" },
  "my-work": { kind: "register", headerActions: { manager: ["primary"] } },
  inbox: { kind: "register", toolbar: "none" },
  activity: { kind: "register", filters: 2, toolbar: "filters" },
  github: { kind: "connection" },
  frameworks: { kind: "overview", overview: "catalogue" },
  "iso27001-isms": { kind: "overview" },
  "hipaa-risk-assessment": { kind: "register", rows: 3 },
  tests: { kind: "register" },
  "prowler-scans": { kind: "register", toolbar: "tabs" },
  "google-workspace": { kind: "connection" },
  "google-cloud": { kind: "connection" },
  slack: { kind: "connection" },
  "email-domains": { kind: "connection" },
  websites: { kind: "connection" },
  "task-sync": { kind: "connection" },
  azure: { kind: "connection" },
  aws: { kind: "connection" },
  entra: { kind: "connection" },
  okta: { kind: "connection" },
  rippling: { kind: "connection" },
  jumpcloud: { kind: "connection" },
  supabase: { kind: "connection" },
  vercel: { kind: "connection" },
  cloudflare: { kind: "connection" },
  netlify: { kind: "connection" },
  render: { kind: "connection" },
  digitalocean: { kind: "connection" },
  "mongodb-atlas": { kind: "connection" },
  intune: { kind: "connection" },
  "jamf-pro": { kind: "connection" },
  kandji: { kind: "connection" },
  "azure-devops": { kind: "connection" },
  bitbucket: { kind: "connection" },
  gitlab: { kind: "connection" },
  "crowdstrike-falcon": { kind: "connection" },
  "microsoft-defender-endpoint": { kind: "connection" },
  datadog: { kind: "connection" },
  knowbe4: { kind: "connection" },
  onepassword: { kind: "connection" },
  pagerduty: { kind: "connection" },
  bamboohr: { kind: "connection" },
  deel: { kind: "connection" },
  jira: { kind: "connection" },
  linear: { kind: "connection" },
  snyk: { kind: "connection" },
  fleet: { kind: "connection" },
  personio: { kind: "connection" },
  hibob: { kind: "connection" },
  auth0: { kind: "connection" },
  tailscale: { kind: "connection" },
  sentinelone: { kind: "connection" },
  oci: { kind: "connection" },
  anthropic: { kind: "connection" },
  openai: { kind: "connection" },
  clerk: { kind: "connection" },
  doppler: { kind: "connection" },
  hetzner: { kind: "connection" },
  terraform: { kind: "connection" },
  kubernetes: { kind: "connection" },
  sentry: { kind: "connection" },
  posthog: { kind: "connection" },
  notion: { kind: "connection" },
  confluence: { kind: "connection" },
  zendesk: { kind: "connection" },
  "sophos-central": { kind: "connection" },
  snowflake: { kind: "connection" },
  "tenable-vm": { kind: "connection" },
  "qualys-vmdr": { kind: "connection" },
  "people-joins": { kind: "connection" },
  "setup-check": { kind: "settings", rows: 6 },
  migrations: { kind: "settings", rows: 5 },
  connectors: { kind: "register", rows: Object.keys(providerDisplay).length },
  notifications: { kind: "settings", rows: 6 },
  "connector-coverage": { kind: "register", toolbar: "none" },
  assets: { kind: "register" },
  "cookie-banner": { kind: "settings", rows: 5, awaitsAreaTabs: true },
  "dpias": { kind: "register", recordSummary: true },
  "transfer-assessments": { kind: "register", recordSummary: true },
  "processing-activities": { kind: "register", recordSummary: true, recordOutcome: true },
  "data-subject-requests": { kind: "register" },
  vulnerabilities: { kind: "register", toolbar: "filters" },
  "trust-center": { kind: "register", rows: 4, toolbar: "none" },
  settings: { kind: "settings", rows: 6 },
  privacy: { kind: "register" },
  audits: { kind: "register" },
};

/** Page layout frame for a workspace view, matching its Settings or skeleton page type. */
export function pageTypeForView(view: WorkspaceView): PageType {
  if (isSettingsView(view)) return "settings";
  return skeletonKind[view].kind;
}

/**
 * The pending state of a workspace view: its companion skeleton in its page type's frame. `record` is a record of the
 * view (`/controls/12`), which loads as a record page, not as the list it belongs to.
 */
export function WorkspacePending({ view, record = false }: { view?: WorkspaceView; record?: boolean }) {
  const session = useOptionalWorkspaceRoute();
  const access = session?.access;
  if (!view) return <PageSkeleton kind="record" label={t("loading.loadingPage")} />;
  const { kind, rows, toolbar, filters, overview, settings, awaitsAreaTabs, recordSummary = false, recordOutcome = false, headerActions } = skeletonKind[view];
  if (record) return <PageSkeleton kind="record" label={labels[view]} hasSummary={recordSummary} hasOutcome={recordOutcome} hasTabs />;
  // Keep the member's section links while the Checks register loads. Only its filters and rows
  // are placeholders. Never show a previous check or grant links from the signed-in hint.
  if (view === "evidence" && session?.checkView && !session.roleRestricted && !parseEvidenceRoute(session.search).checkId?.trim()
      && access?.role === "operator" && access.workspaceId !== "demo" && reachesSection(access, "evidenceDocuments")) {
    return (
      <Page type="register" tabs={<EvidenceSections current="checks" end={<FacetSkeleton />} />}>
        <PageSkeleton kind="register" label={labels.evidence} />
      </Page>
    );
  }
  // The placeholders follow the screen's own rule (`manageRisks`, `managePolicies`, `MANAGE_INCIDENTS_REQUIRES`, My work's
  // team queue all need programme management), so a member who gets no button sees no placeholder for one. Before the
  // session is known, the first paint goes by the role this browser signed in with last time.
  const manager = access ? meets(access, MANAGE_INCIDENTS_REQUIRES) : signedInHint() === "operator";
  const pendingActions = manager ? headerActions?.manager : headerActions?.everyone;
  const skeleton = (
    <PageSkeleton
      kind={kind}
      setupPhases={kind === "dashboard" && manager ? SETUP_PHASES : undefined}
      label={labels[view]}
      rows={rows}
      toolbar={toolbar}
      filters={filters}
      overview={overview}
      settings={settings}
      awaitsAreaTabs={awaitsAreaTabs}
      headerActions={pendingActions}
    />
  );
  if (access && (view === "assets" || view === "connectors" || view === "connector-coverage")) {
    return <PendingConnectorsFrame view={view}>{skeleton}</PendingConnectorsFrame>;
  }
  return skeleton;
}

export function WorkspaceEntryPending() {
  return (
    <EntryPendingFrame>
      <EntryPendingSkeleton label={t("loading.loadingWorkspace")} />
    </EntryPendingFrame>
  );
}
