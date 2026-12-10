import type { IconName } from "@astryxdesign/core/Icon";
import type { ComponentType, SVGProps } from "react";
import type { WorkspaceAccess } from "./api";
import { ApiTokensIcon, ApplicabilityIcon, ChangesIcon, ConnectorCoverageIcon, ConnectorsIcon, DataSubjectRequestsIcon, EvidenceRetentionIcon, FrameworksIcon, InternalAuditsIcon, Iso27001IsmsIcon, MembersIcon, MigrationsIcon, NotificationsIcon, PoliciesIcon, ProcessingActivitiesIcon, ProwlerScansIcon, SetupCheckIcon, TestsIcon, TrustCenterIcon, VendorsIcon, VulnerabilitiesIcon } from "./nav-icons";
import { IncidentsIcon } from "./incidents/IncidentsIcon";
import { workspaceHref } from "./routes/paths";
import { isRoleRestricted, roleStartView } from "./workspace-session/selectors";

export const roleLabels: Record<WorkspaceAccess["role"], string> = {
  operator: "Operator",
  reviewer: "Reviewer",
  tester: "Tester",
  participant: "Participant",
};

export const views = {
  "my-work": { label: "My work", href: workspaceHref("my-work") },
  overview: { label: "Overview", href: "/" },
  evidence: { label: "Evidence", href: workspaceHref("evidence") },
  "evidence-retention": { label: "Evidence retention", href: workspaceHref("evidence-retention") },
  "google-workspace": { label: "Google Workspace", href: workspaceHref("google-workspace") },
  "google-cloud": { label: "Google Cloud", href: workspaceHref("google-cloud") },
  slack: { label: "Slack", href: workspaceHref("slack") },
  "email-domains": { label: "Email domains", href: workspaceHref("email-domains") },
  azure: { label: "Azure", href: workspaceHref("azure") },
  aws: { label: "AWS", href: workspaceHref("aws") },
  entra: { label: "Microsoft Entra ID", href: workspaceHref("entra") },
  okta: { label: "Okta", href: workspaceHref("okta") },
  rippling: { label: "Rippling", href: workspaceHref("rippling") },
  jumpcloud: { label: "JumpCloud", href: workspaceHref("jumpcloud") },
  supabase: { label: "Supabase", href: workspaceHref("supabase") },
  vercel: { label: "Vercel", href: workspaceHref("vercel") },
  cloudflare: { label: "Cloudflare", href: workspaceHref("cloudflare") },
  netlify: { label: "Netlify", href: workspaceHref("netlify") },
  heroku: { label: "Heroku", href: workspaceHref("heroku") },
  render: { label: "Render", href: workspaceHref("render") },
  digitalocean: { label: "DigitalOcean", href: workspaceHref("digitalocean") },
  "mongodb-atlas": { label: "MongoDB Atlas", href: workspaceHref("mongodb-atlas") },
  intune: { label: "Microsoft Intune", href: workspaceHref("intune") },
  "jamf-pro": { label: "Jamf Pro", href: workspaceHref("jamf-pro") },
  kandji: { label: "Kandji (Iru)", href: workspaceHref("kandji") },
  "azure-devops": { label: "Azure DevOps", href: workspaceHref("azure-devops") },
  bitbucket: { label: "Bitbucket Cloud", href: workspaceHref("bitbucket") },
  gitlab: { label: "GitLab", href: workspaceHref("gitlab") },
  "crowdstrike-falcon": { label: "CrowdStrike Falcon", href: workspaceHref("crowdstrike-falcon") },
  "microsoft-defender-endpoint": { label: "Microsoft Defender for Endpoint", href: workspaceHref("microsoft-defender-endpoint") },
  datadog: { label: "Datadog", href: workspaceHref("datadog") },
  knowbe4: { label: "KnowBe4", href: workspaceHref("knowbe4") },
  onepassword: { label: "1Password", href: workspaceHref("onepassword") },
  pagerduty: { label: "PagerDuty", href: workspaceHref("pagerduty") },
  bamboohr: { label: "BambooHR", href: workspaceHref("bamboohr") },
  deel: { label: "Deel", href: workspaceHref("deel") },
  jira: { label: "Jira Cloud", href: workspaceHref("jira") },
  linear: { label: "Linear", href: workspaceHref("linear") },
  snyk: { label: "Snyk", href: workspaceHref("snyk") },
  engagements: { label: "Audit engagements", href: workspaceHref("engagements") },
  findings: { label: "External findings", href: workspaceHref("findings") },
  "internal-audits": { label: "Internal audits", href: workspaceHref("internal-audits") },
  controls: { label: "Controls", href: workspaceHref("controls") },
  "program-scope": { label: "Program scope", href: workspaceHref("program-scope") },
  "risk-register": { label: "Risk register", href: workspaceHref("risk-register") },
  incidents: { label: "Incidents", href: workspaceHref("incidents") },
  vendors: { label: "Vendors", href: workspaceHref("vendors") },
  changes: { label: "Changes", href: workspaceHref("changes") },
  "applicability-statements": { label: "Statement of Applicability", href: workspaceHref("applicability-statements") },
  policies: { label: "Policies", href: workspaceHref("policies") },
  "assigned-policies": { label: "Assigned policies", href: workspaceHref("assigned-policies") },
  members: { label: "Members", href: workspaceHref("members") },
  "api-tokens": { label: "API tokens", href: workspaceHref("api-tokens") },
  activity: { label: "Activity", href: workspaceHref("activity") },
  frameworks: { label: "Frameworks", href: workspaceHref("frameworks") },
  "iso27001-isms": { label: "ISO 27001 ISMS", href: workspaceHref("iso27001-isms") },
  "setup-check": { label: "Setup check", href: workspaceHref("setup-check") },
  migrations: { label: "Migrations", href: workspaceHref("migrations") },
  connectors: { label: "Connectors", href: workspaceHref("connectors") },
  notifications: { label: "Notifications", href: workspaceHref("notifications") },
  tests: { label: "Tests", href: workspaceHref("tests") },
  "prowler-scans": { label: "Prowler scans", href: workspaceHref("prowler-scans") },
  "connector-coverage": { label: "Connector coverage", href: workspaceHref("connector-coverage") },
  "processing-activities": { label: "Processing activities", href: workspaceHref("processing-activities") },
  "data-subject-requests": { label: "Data subject requests", href: workspaceHref("data-subject-requests") },
  vulnerabilities: { label: "Vulnerabilities", href: workspaceHref("vulnerabilities") },
  "trust-center": { label: "Trust Center", href: workspaceHref("trust-center") },
} as const;

export type ViewKey = keyof typeof views;

/** The link to the screen a member starts on after sign-in (`roleStartView`). */
export function startHref(access: WorkspaceAccess): string {
  return views[roleStartView(access)].href;
}

/** An operator starts on Home at `/`; the public demo keeps the overview of recorded checks there. */
const OPERATOR_HOME_LABEL = "Home";

/** A view's navigation label and page title for the signed-in member. */
export function viewLabel(key: ViewKey, access: WorkspaceAccess | undefined): string {
  return key === "overview" && access?.role === "operator" ? OPERATOR_HOME_LABEL : views[key].label;
}
export type View = ViewKey | "github";

/**
 * DESIGN.md 4.7: the one line a view's header shows under its title. A view that is not listed draws its own line
 * (Home, My work, Notifications, Policies, External findings, Frameworks, Tests, Connector coverage) or has none yet.
 */
const viewDescriptions: Partial<Record<View, string>> = {
  evidence: "Check results from connected sources, documents and requests.",
  "evidence-retention": "Retention schedules by evidence class, deletion previews, legal holds and verifiable tombstones.",
  controls: "The controls you operate, with their owners, evidence and review dates.",
  "risk-register": "Risks to the program, with their owners, ratings and treatment.",
  changes: "Changes made outside a code host, with their approvals, rollback plans and outcomes.",
  incidents: "Security incidents and personal data breaches, with timelines and deadlines.",
  "applicability-statements": "Statements of which controls apply, and why the others are excluded.",
  "iso27001-isms": "ISO/IEC 27001:2022 Statement of Applicability, risk treatment, clauses 4–10 and gaps.",
  engagements: "Engagements with independent auditors and the evidence shared with them.",
  "internal-audits": "Internal audits, management reviews and corrective actions for your compliance program.",
  members: "People who can sign in to this workspace, and their roles.",
  "api-tokens": "Tokens that let scripts read status, push custom rule results or upload evidence.",
  connectors: "The sources evidence is collected from, and their health.",
  "program-scope": "The systems, entities and environments the program covers.",
  activity: "Who did what in this workspace, newest first.",
  "setup-check": "Sign-in, connectors, the HTTPS endpoint and evidence storage, tested live.",
  migrations: "Rehearse and run imports from another compliance platform, and review past reports.",
  "trust-center": "Published security documents and the public subprocessor list for external readers.",
  "google-workspace": "What Open Compliance reads from Google Workspace, when it runs and how its tests ran.",
  "google-cloud": "What Open Compliance reads from Google Cloud, when it runs and how its tests ran.",
  slack: "What Open Compliance reads from Slack, when it runs and how its tests ran.",
  "email-domains": "The domains you send mail from, checked for SPF, DKIM and DMARC.",
  azure: "What Open Compliance reads from Azure, when it runs and how its tests ran.",
  aws: "What Open Compliance reads from AWS, when it runs and how its tests ran.",
  entra: "What Open Compliance reads from Microsoft Entra ID, when it runs and how its tests ran.",
  okta: "What Open Compliance reads from Okta, when it runs and how its tests ran.",
  rippling: "What Open Compliance reads from Rippling, when it runs and how its tests ran.",
  jumpcloud: "What Open Compliance reads from JumpCloud, when it runs and how its tests ran.",
  supabase: "What Open Compliance reads from Supabase, when it runs and how its tests ran.",
  vercel: "What Open Compliance reads from Vercel, when it runs and how its tests ran.",
  cloudflare: "What Open Compliance reads from Cloudflare, when it runs and how its tests ran.",
  netlify: "What Open Compliance reads from Netlify, when it runs and how its tests ran.",
  heroku: "What Open Compliance reads from Heroku, when it runs and how its tests ran.",
  render: "What Open Compliance reads from Render, when it runs and how its tests ran.",
  digitalocean: "What Open Compliance reads from DigitalOcean, when it runs and how its tests ran.",
  "mongodb-atlas": "What Open Compliance reads from MongoDB Atlas, when it runs and how its tests ran.",
  intune: "What Open Compliance reads from Microsoft Intune, when it runs and how its tests ran.",
  "jamf-pro": "What Open Compliance reads from Jamf Pro, when it runs and how its tests ran.",
  kandji: "What Open Compliance reads from Kandji (Iru), when it runs and how its test ran.",
  "azure-devops": "What Open Compliance reads from Azure DevOps, when it runs and how its tests ran.",
  bitbucket: "What Open Compliance reads from Bitbucket Cloud, when it runs and how its tests ran.",
  gitlab: "What Open Compliance reads from GitLab, when it runs and how its tests ran.",
  "crowdstrike-falcon": "What Open Compliance reads from CrowdStrike Falcon, when it runs and how its tests ran.",
  "microsoft-defender-endpoint": "What Open Compliance reads from Microsoft Defender for Endpoint, when it runs and how its tests ran.",
  datadog: "What Open Compliance reads from Datadog, when it runs and how its test ran.",
  knowbe4: "What Open Compliance reads from KnowBe4, when it runs and how its test ran.",
  onepassword: "What Open Compliance reads from 1Password, when it runs and how its test ran.",
  pagerduty: "What Open Compliance reads from PagerDuty, when it runs and how its tests ran.",
  bamboohr: "What Open Compliance reads from BambooHR, when it runs and how its tests ran.",
  deel: "What Open Compliance reads from Deel, when it runs and how its tests ran.",
  jira: "What Open Compliance reads from Jira Cloud, when it runs and how its tests ran.",
  linear: "What Open Compliance reads from Linear, when it runs and how its tests ran.",
  snyk: "What Open Compliance reads from Snyk, when it runs and how its tests ran.",
  "processing-activities": "Processing activities under GDPR Article 30, with DPIA screening and review dates.",
  "data-subject-requests": "Log GDPR rights requests, track statutory deadlines, and export pseudonymised proof.",
  vulnerabilities: "Vulnerabilities from scanners and manual entry, with policy deadlines and closure.",
  "prowler-scans": "Imported Prowler AWS reports, expected-scope coverage and check results.",
  github: "What Open Compliance reads from GitHub, when it runs and how its tests ran.",
};

export function viewDescription(key: View): string | undefined {
  return viewDescriptions[key];
}

export type NavIcon = IconName | ComponentType<SVGProps<SVGSVGElement>>;

export const publicViewKeys: readonly RailView[] = ["overview", "evidence"];

export const roleViewKeys: Record<WorkspaceAccess["role"], readonly ViewKey[]> = {
  operator: [
    "my-work",
    "overview",
    "evidence",
    "evidence-retention",
    "google-workspace",
    "google-cloud",
    "slack",
    "email-domains",
    "azure",
    "aws",
    "entra",
    "okta",
    "rippling",
    "jumpcloud",
    "supabase",
    "vercel",
    "cloudflare",
    "netlify",
    "heroku",
    "render",
    "digitalocean",
    "mongodb-atlas",
    "intune",
    "jamf-pro",
    "kandji",
    "azure-devops",
    "bitbucket",
    "gitlab",
    "crowdstrike-falcon",
    "microsoft-defender-endpoint",
    "datadog",
    "knowbe4",
    "onepassword",
    "pagerduty",
    "bamboohr",
    "deel",
    "jira",
    "linear",
    "snyk",
    "engagements",
    "findings",
    "internal-audits",
    "controls",
    "program-scope",
    "risk-register",
    "incidents",
    "vendors",
    "changes",
    "applicability-statements",
    "policies",
    "members",
    "api-tokens",
    "activity",
    "frameworks",
    "iso27001-isms",
    "notifications",
    "migrations",
    "setup-check",
    "connectors",
    "connector-coverage",
    "tests",
    "prowler-scans",
    "processing-activities",
    "data-subject-requests",
    "vulnerabilities",
    "trust-center",
  ],
  reviewer: ["my-work", "evidence", "engagements", "internal-audits", "incidents", "vendors", "changes", "tests", "data-subject-requests", "vulnerabilities"],
  tester: ["my-work", "findings"],
  participant: ["my-work", "assigned-policies", "changes"],
};

/**
 * The rail. A connector's own page is not an item: Connectors lists every connector and opens each
 * one's page, so a connector added later changes nothing here.
 */
export const workflowNavGroups = [
  {
    id: "work",
    title: "Your work",
    items: ["my-work"],
  },
  {
    id: "monitoring",
    title: "Monitoring & evidence",
    items: ["overview", "evidence", "evidence-retention", "connectors", "connector-coverage", "tests", "prowler-scans"],
  },
  {
    id: "controls",
    title: "Controls & governance",
    items: [
      "controls",
      "program-scope",
      "risk-register",
      "incidents",
      "vendors",
      "changes",
      "applicability-statements",
      "policies",
      "assigned-policies",
      "frameworks",
      "iso27001-isms",
      "data-subject-requests",
      "processing-activities",
      "vulnerabilities",
    ],
  },
  {
    id: "audits",
    title: "Audits & review",
    items: ["engagements", "findings", "internal-audits", "trust-center", "members", "api-tokens", "activity", "notifications", "migrations", "setup-check"],
  },
] as const satisfies readonly { id: string; title: string; items: readonly ViewKey[] }[];

type RailView = (typeof workflowNavGroups)[number]["items"][number];

/** One icon per rail item. A view the rail does not list, such as a connector's own page, has none. */
export const viewIcons: Record<RailView, NavIcon> = {
  "my-work": "success",
  overview: "viewColumns",
  evidence: "copy",
  "evidence-retention": EvidenceRetentionIcon,
  controls: "check",
  "program-scope": "funnel",
  "risk-register": "warning",
  incidents: IncidentsIcon,
  vendors: VendorsIcon,
  changes: ChangesIcon,
  "applicability-statements": ApplicabilityIcon,
  policies: PoliciesIcon,
  "assigned-policies": "check",
  engagements: "checkDouble",
  findings: "search",
  "internal-audits": InternalAuditsIcon,
  members: MembersIcon,
  "api-tokens": ApiTokensIcon,
  activity: "clock",
  frameworks: FrameworksIcon,
  "iso27001-isms": Iso27001IsmsIcon,
  "setup-check": SetupCheckIcon,
  migrations: MigrationsIcon,
  connectors: ConnectorsIcon,
  notifications: NotificationsIcon,
  tests: TestsIcon,
  "prowler-scans": ProwlerScansIcon,
  "connector-coverage": ConnectorCoverageIcon,
  "processing-activities": ProcessingActivitiesIcon,
  "data-subject-requests": DataSubjectRequestsIcon,
  vulnerabilities: VulnerabilitiesIcon,
  "trust-center": TrustCenterIcon,
};

export type ResolvedNavItem = {
  key: RailView;
  label: string;
  href: string;
  icon: NavIcon;
  isSelected: boolean;
};

export function resolveWorkflowNavGroups(access: WorkspaceAccess, currentView: View | undefined) {
  const allowedViews = new Set<ViewKey>(
    roleViewKeys[access.role].filter((key) => !isRoleRestricted(access, key)),
  );

  return workflowNavGroups
    .map((group) => {
      const items: ResolvedNavItem[] = [];
      for (const itemKey of group.items) {
        if (!allowedViews.has(itemKey)) continue;
        items.push({
          key: itemKey,
          label: viewLabel(itemKey, access),
          href: views[itemKey].href,
          icon: viewIcons[itemKey],
          isSelected: currentView === itemKey,
        });
      }
      return { id: group.id, title: group.title, items };
    })
    .filter((group) => group.items.length > 0);
}
