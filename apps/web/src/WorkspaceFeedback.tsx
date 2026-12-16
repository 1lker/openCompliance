import { i18n } from "./i18n";
import { providerDisplay } from "./connectors/providerDisplay";
import { isSettingsView } from "./settings/sections";
import { EntryPendingFrame, type PageType } from "./ui/layout";
import {
  CheckDetailSkeletonBody,
  EntryPendingSkeleton,
  PageSkeleton,
  PendingBox,
  type PageSkeletonKind,
} from "./ui/states/PageSkeleton";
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
  get controls() { return t("loading.loadingControls"); },
  get "program-scope"() { return t("loading.loadingProgramScope"); },
  get responsibilities() { return t("loading.loadingResponsibilities"); },
  get "program-profile"() { return t("loading.loadingTheCompanyProfile"); },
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
  get "assigned-policies"() { return t("loading.loadingAssignedPolicies"); },
  get members() { return t("loading.loadingMembers"); },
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
  get heroku() { return t("loading.loadingTheHerokuConnection"); },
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
  get "people-joins"() { return t("loading.loadingPeopleJoins"); },
  get "setup-check"() { return t("loading.runningTheSetupCheck"); },
  get migrations() { return t("loading.loadingImports"); },
  get connectors() { return t("loading.loadingConnectors"); },
  get notifications() { return t("loading.loadingNotifications"); },
  get "connector-coverage"() { return t("loading.loadingConnectorCoverage"); },
  get assets() { return t("loading.loadingAssets"); },
  get "processing-activities"() { return t("loading.loadingProcessingActivities"); },
  get "data-subject-requests"() { return t("loading.loadingDataSubjectRequests"); },
  get vulnerabilities() { return t("loading.loadingVulnerabilities"); },
  get "trust-center"() { return t("loading.loadingTrustCenter"); },
  get settings() { return t("loading.loadingSettings"); },
  get privacy() { return t("loading.loadingPrivacy"); },
  get audits() { return t("loading.loadingAudits"); },
};

/** `filters` is set only for a register whose own page puts a `FilterBar` in the header, sized to that bar. */
const skeletonKind: Record<WorkspaceView, { kind: PageSkeletonKind; rows?: number; filters?: number; hasSearch?: boolean }> = {
  overview: { kind: "overview" },
  evidence: { kind: "split" },
  "evidence-retention": { kind: "register", rows: 4 },
  engagements: { kind: "register", rows: 5 },
  findings: { kind: "register", rows: 5, filters: 1 },
  "internal-audits": { kind: "register", rows: 5 },
  "access-reviews": { kind: "register", rows: 5 },
  questionnaires: { kind: "register", rows: 5 },
  controls: { kind: "register", rows: 5, filters: 5 },
  "program-scope": { kind: "register", rows: 5, filters: 1, hasSearch: false },
  responsibilities: { kind: "register", rows: 5, filters: 0, hasSearch: false },
  "program-profile": { kind: "settings", rows: 6 },
  "risk-register": { kind: "register", rows: 5 },
  people: { kind: "register", rows: 5 },
  incidents: { kind: "register", rows: 5 },
  vendors: { kind: "register", rows: 5 },
  changes: { kind: "register", rows: 5 },
  "applicability-statements": { kind: "register", rows: 5 },
  policies: { kind: "register", rows: 5 },
  "assigned-policies": { kind: "register", rows: 5 },
  members: { kind: "register", rows: 5 },
  "api-tokens": { kind: "register", rows: 3 },
  "ai-assistants": { kind: "register", rows: 2 },
  "my-work": { kind: "overview" },
  inbox: { kind: "register", rows: 6 },
  activity: { kind: "register", rows: 5, filters: 3 },
  github: { kind: "connection" },
  frameworks: { kind: "register", rows: 5 },
  "iso27001-isms": { kind: "overview" },
  "hipaa-risk-assessment": { kind: "register", rows: 3 },
  tests: { kind: "register", rows: 3, filters: 3 },
  "prowler-scans": { kind: "register", rows: 5 },
  "google-workspace": { kind: "connection" },
  "google-cloud": { kind: "connection" },
  slack: { kind: "connection" },
  "email-domains": { kind: "connection" },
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
  heroku: { kind: "connection" },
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
  "people-joins": { kind: "connection" },
  "setup-check": { kind: "settings", rows: 6 },
  migrations: { kind: "settings", rows: 5 },
  connectors: { kind: "register", rows: Object.keys(providerDisplay).length },
  notifications: { kind: "settings", rows: 6 },
  "connector-coverage": { kind: "overview" },
  assets: { kind: "register", rows: 5, filters: 3 },
  "processing-activities": { kind: "register", rows: 5, filters: 4 },
  "data-subject-requests": { kind: "register", rows: 5 },
  vulnerabilities: { kind: "register", rows: 5, filters: 3 },
  "trust-center": { kind: "register", rows: 4 },
  settings: { kind: "settings", rows: 6 },
  privacy: { kind: "register", rows: 5 },
  audits: { kind: "register", rows: 5 },
};

/** Page layout frame for a workspace view, matching its Settings or skeleton page type. */
export function pageTypeForView(view: WorkspaceView): PageType {
  if (isSettingsView(view)) return "settings";
  const { kind } = skeletonKind[view];
  return kind === "split" ? "register" : kind;
}

/** The detail pane of Evidence while one check's detail is read; the list beside it stays. */
export function CheckDetailPending() {
  return (
    <PendingBox label={t("loading.loadingCheck")}>
      <CheckDetailSkeletonBody />
    </PendingBox>
  );
}

export function WorkspacePending({ view }: { view?: WorkspaceView }) {
  if (!view) return <PageSkeleton kind="record" label={t("loading.loadingPage")} />;
  const { kind, rows, filters, hasSearch } = skeletonKind[view];
  return <PageSkeleton kind={kind} label={labels[view]} rows={rows} filters={filters} hasSearch={hasSearch} />;
}

export function WorkspaceEntryPending() {
  return (
    <EntryPendingFrame>
      <EntryPendingSkeleton label={t("loading.loadingWorkspace")} />
    </EntryPendingFrame>
  );
}
