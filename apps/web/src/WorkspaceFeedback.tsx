import { i18n } from "./i18n";
import { providerDisplay } from "./connectors/providerDisplay";
import { isSettingsView } from "./settings/sections";
import { EntryPendingFrame, type PageType } from "./ui/layout";
import {
  CheckDetailSkeletonBody,
  EntryPendingSkeleton,
  PageSkeleton,
  PendingBox,
  type OverviewSkeletonLayout,
  type PageSkeletonKind,
  type RegisterToolbarSkeleton,
  type SettingsSkeletonLayout,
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
  get scim() { return i18n.t("scim:loading"); },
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
  fleet: "Loading Fleet",
  "sophos-central": "Loading Sophos Central",
  snowflake: "Loading Snowflake",
  "tenable-vm": "Loading Tenable VM",
  "qualys-vmdr": "Loading Qualys VMDR",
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

type SkeletonLayout = {
  kind: PageSkeletonKind;
  /** A list whose length is known (a fixed set of settings rows, every connector); otherwise rows fill the window. */
  rows?: number;
  /**
   * The register's filter row: view tabs with search and filters on one line (the default), view tabs only, filters
   * only, or none. A view inside an area shell (Connectors, Audits, Privacy) has its tab row from the shell already.
   */
  toolbar?: RegisterToolbarSkeleton;
  filters?: number;
  overview?: OverviewSkeletonLayout;
  settings?: SettingsSkeletonLayout;
  /** Its records open with a summary line (a control's objective, an incident's summary). */
  recordSummary?: boolean;
};

/** Each view's companion skeleton: its page type, and the filter row and rows its loaded page draws (DESIGN.md 4.5). */
const skeletonKind: Record<WorkspaceView, SkeletonLayout> = {
  overview: { kind: "dashboard" },
  evidence: { kind: "split" },
  "evidence-retention": { kind: "register", rows: 4, toolbar: "none" },
  engagements: { kind: "register" },
  findings: { kind: "register" },
  "internal-audits": { kind: "register" },
  "access-reviews": { kind: "register", toolbar: "tabs" },
  questionnaires: { kind: "register" },
  controls: { kind: "register", filters: 3, recordSummary: true },
  "program-scope": { kind: "register", filters: 1, toolbar: "filters" },
  responsibilities: { kind: "register", toolbar: "none" },
  "program-profile": { kind: "settings", settings: "steps" },
  governance: { kind: "register" },
  "risk-register": { kind: "register", filters: 4 },
  people: { kind: "register", toolbar: "tabs" },
  incidents: { kind: "register", recordSummary: true },
  vendors: { kind: "register" },
  changes: { kind: "register", toolbar: "filters" },
  "applicability-statements": { kind: "register" },
  policies: { kind: "register" },
  "assigned-policies": { kind: "register" },
  members: { kind: "register" },
  scim: { kind: "register", rows: 3, toolbar: "none" },
  "api-tokens": { kind: "register", rows: 3, toolbar: "none" },
  "ai-assistants": { kind: "register", rows: 2, toolbar: "none" },
  "my-work": { kind: "register" },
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
  fleet: { kind: "connection" },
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
  "cookie-banner": { kind: "settings", rows: 5 },
  "processing-activities": { kind: "register", recordSummary: true },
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

/**
 * The pending state of a workspace view: its companion skeleton in its page type's frame. `record` is a record of the
 * view (`/controls/12`), which loads as a record page, not as the list it belongs to.
 */
export function WorkspacePending({ view, record = false }: { view?: WorkspaceView; record?: boolean }) {
  if (!view) return <PageSkeleton kind="record" label="Loading page" />;
  const { kind, rows, toolbar, filters, overview, settings, recordSummary = false } = skeletonKind[view];
  if (record) return <PageSkeleton kind="record" label={labels[view]} hasSummary={recordSummary} />;
  return (
    <PageSkeleton
      kind={kind}
      label={labels[view]}
      rows={rows}
      toolbar={toolbar}
      filters={filters}
      overview={overview}
      settings={settings}
    />
  );
}

export function WorkspaceEntryPending() {
  return (
    <EntryPendingFrame>
      <EntryPendingSkeleton label="Loading workspace" />
    </EntryPendingFrame>
  );
}
