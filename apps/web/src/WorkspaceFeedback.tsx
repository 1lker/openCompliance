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

const labels: Record<WorkspaceView, string> = {
  overview: "Loading workspace overview",
  evidence: "Loading evidence",
  "evidence-retention": "Loading evidence retention",
  engagements: "Loading audit engagements",
  findings: "Loading external findings",
  "internal-audits": "Loading internal audits",
  "access-reviews": "Loading access reviews",
  questionnaires: "Loading security questionnaires",
  controls: "Loading controls",
  "program-scope": "Loading program scope",
  responsibilities: "Loading responsibilities",
  "program-profile": "Loading the company profile",
  get governance() { return i18n.t("governance.loading"); },
  "risk-register": "Loading risk register",
  people: "Loading people",
  incidents: "Loading incidents",
  vendors: "Loading vendors",
  changes: "Loading changes",
  "applicability-statements": "Loading applicability statements",
  policies: "Loading policies",
  frameworks: "Loading frameworks",
  "iso27001-isms": "Loading ISO 27001 ISMS",
  "hipaa-risk-assessment": "Loading HIPAA risk assessments",
  tests: "Loading tests",
  "prowler-scans": "Loading Prowler scans",
  "assigned-policies": "Loading assigned policies",
  members: "Loading members",
  "api-tokens": "Loading API tokens",
  "ai-assistants": "Loading AI assistants",
  "my-work": "Loading my work",
  inbox: "Loading your inbox",
  activity: "Loading workspace activity",
  github: "Loading GitHub connection",
  "google-workspace": "Loading Google Workspace",
  "google-cloud": "Loading Google Cloud",
  slack: "Loading Slack",
  "email-domains": "Loading email domains",
  azure: "Loading Azure connection",
  aws: "Loading the AWS account",
  entra: "Loading Microsoft Entra ID",
  okta: "Loading the Okta connection",
  rippling: "Loading the Rippling connection",
  jumpcloud: "Loading the JumpCloud connection",
  supabase: "Loading the Supabase connection",
  vercel: "Loading the Vercel connection",
  cloudflare: "Loading the Cloudflare connection",
  netlify: "Loading the Netlify connection",
  heroku: "Loading the Heroku connection",
  render: "Loading the Render connection",
  digitalocean: "Loading the DigitalOcean connection",
  "mongodb-atlas": "Loading the MongoDB Atlas connection",
  intune: "Loading Microsoft Intune",
  "jamf-pro": "Loading Jamf Pro",
  kandji: "Loading Kandji (Iru)",
  "azure-devops": "Loading the Azure DevOps connection",
  bitbucket: "Loading the Bitbucket Cloud connection",
  gitlab: "Loading the GitLab connection",
  "crowdstrike-falcon": "Loading CrowdStrike Falcon",
  "microsoft-defender-endpoint": "Loading Microsoft Defender for Endpoint",
  datadog: "Loading Datadog",
  knowbe4: "Loading KnowBe4",
  onepassword: "Loading 1Password",
  pagerduty: "Loading PagerDuty",
  bamboohr: "Loading the BambooHR connection",
  deel: "Loading the Deel connection",
  jira: "Loading Jira Cloud",
  linear: "Loading Linear",
  snyk: "Loading Snyk",
  "people-joins": "Loading People joins",
  "setup-check": "Running the setup check",
  migrations: "Loading imports",
  connectors: "Loading connectors",
  notifications: "Loading notifications",
  "connector-coverage": "Loading connector coverage",
  assets: "Loading assets",
  get "cookie-banner"() { return i18n.t("cookies.loading"); },
  "processing-activities": "Loading processing activities",
  "data-subject-requests": "Loading data subject requests",
  vulnerabilities: "Loading vulnerabilities",
  "trust-center": "Loading Trust Center",
  settings: "Loading settings",
  privacy: "Loading privacy",
  audits: "Loading audits",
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
  governance: { kind: "register", rows: 5 },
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
  "cookie-banner": { kind: "settings", rows: 5 },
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
    <PendingBox label="Loading check">
      <CheckDetailSkeletonBody />
    </PendingBox>
  );
}

export function WorkspacePending({ view }: { view?: WorkspaceView }) {
  if (!view) return <PageSkeleton kind="record" label="Loading page" />;
  const { kind, rows, filters, hasSearch } = skeletonKind[view];
  return <PageSkeleton kind={kind} label={labels[view]} rows={rows} filters={filters} hasSearch={hasSearch} />;
}

export function WorkspaceEntryPending() {
  return (
    <EntryPendingFrame>
      <EntryPendingSkeleton label="Loading workspace" />
    </EntryPendingFrame>
  );
}
