import type { IconName } from "@astryxdesign/core/Icon";
import type { ComponentType, SVGProps } from "react";
import type { WorkspaceAccess } from "./api";
import { resolveActiveSectionId, visibleAuditsSections } from "./audits/sections";
import { providerDisplay, providerOfScreen } from "./connectors/providerDisplay";
import { HIPAA_PACK_NAME, hipaaPackHref, registerHref } from "./hipaa-risk-assessment/route";
import { IncidentsIcon } from "./incidents/IncidentsIcon";
import {
  AccessReviewsIcon,
  AuditsIcon,
  ChangesIcon,
  ConnectorsIcon,
  FrameworksIcon,
  HomeIcon,
  InboxIcon,
  PoliciesIcon,
  PrivacyIcon,
  SettingsIcon,
  TestsIcon,
  TrustCenterIcon,
  VendorsIcon,
  VulnerabilitiesIcon,
} from "./nav-icons";
import { workspaceHref } from "./routes/paths";
import type { BreadcrumbSegment } from "./ui/layout/PageHostContext";
import { reachesSection } from "./workspace-session/capabilities";
import { isRoleRestricted, roleStartView } from "./workspace-session/selectors";

export const roleLabels: Record<WorkspaceAccess["role"], string> = {
  operator: "Operator",
  reviewer: "Reviewer",
  tester: "Tester",
  participant: "Participant",
};

/** Privacy framework IDs whose activation enables the conditional Privacy rail item (IAN-601). */
export const PRIVACY_FRAMEWORK_IDS: ReadonlySet<string> = new Set([
  "eu-gdpr",
  "uk-gdpr",
  "tr-kvkk",
]);

export const views = {
  "my-work": { label: "My work", href: workspaceHref("my-work") },
  inbox: { label: "Inbox", href: workspaceHref("inbox") },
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
  "people-joins": { label: "People joins", href: workspaceHref("people-joins") },
  audits: { label: "Audits", href: workspaceHref("audits") },
  engagements: { label: "Audit engagements", href: workspaceHref("engagements") },
  findings: { label: "External findings", href: workspaceHref("findings") },
  "internal-audits": { label: "Internal audits", href: workspaceHref("internal-audits") },
  "access-reviews": { label: "Access reviews", href: workspaceHref("access-reviews") },
  questionnaires: { label: "Security questionnaires", href: workspaceHref("questionnaires") },
  controls: { label: "Controls", href: workspaceHref("controls") },
  "program-scope": { label: "Program scope", href: workspaceHref("program-scope") },
  responsibilities: { label: "Responsibilities", href: workspaceHref("responsibilities") },
  "program-profile": { label: "Company profile", href: workspaceHref("program-profile") },
  "risk-register": { label: "Risks", href: workspaceHref("risk-register") },
  incidents: { label: "Incidents", href: workspaceHref("incidents") },
  vendors: { label: "Vendors", href: workspaceHref("vendors") },
  changes: { label: "Changes", href: workspaceHref("changes") },
  "applicability-statements": { label: "Statement of Applicability", href: workspaceHref("applicability-statements") },
  policies: { label: "Policies", href: workspaceHref("policies") },
  people: { label: "People", href: workspaceHref("people") },
  "assigned-policies": { label: "Assigned policies", href: workspaceHref("assigned-policies") },
  settings: { label: "Settings", href: workspaceHref("settings") },
  members: { label: "Members", href: workspaceHref("members") },
  "scim": { label: "SCIM provisioning", href: workspaceHref("scim") },
  "api-tokens": { label: "API tokens", href: workspaceHref("api-tokens") },
  "ai-assistants": { label: "AI assistants", href: workspaceHref("ai-assistants") },
  activity: { label: "Activity log", href: workspaceHref("activity") },
  frameworks: { label: "Frameworks", href: workspaceHref("frameworks") },
  "iso27001-isms": { label: "ISO 27001 ISMS", href: workspaceHref("iso27001-isms") },
  "hipaa-risk-assessment": { label: "HIPAA risk assessment", href: workspaceHref("hipaa-risk-assessment") },
  "setup-check": { label: "Workspace", href: workspaceHref("setup-check") },
  migrations: { label: "Import", href: workspaceHref("migrations") },
  connectors: { label: "Connectors", href: workspaceHref("connectors") },
  notifications: { label: "Notifications", href: workspaceHref("notifications") },
  tests: { label: "Tests", href: workspaceHref("tests") },
  "prowler-scans": { label: "Prowler scans", href: workspaceHref("prowler-scans") },
  "connector-coverage": { label: "Connector coverage", href: workspaceHref("connector-coverage") },
  assets: { label: "Assets", href: workspaceHref("assets") },
  privacy: { label: "Privacy", href: workspaceHref("privacy") },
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
  evidence: "Automated check results and collected compliance evidence.",
  "evidence-retention": "Manage retention schedules, legal holds, and deletion receipts.",
  controls: "The controls you operate, with their owners, evidence and review dates.",
  "risk-register": "Risks to the program, with their owners, ratings and treatment.",
  people: "Everyone the program covers, with their policies, trainings and screening.",
  changes: "Changes made outside a code host, with their approvals, rollback plans and outcomes.",
  incidents: "Security incidents and personal data breaches, with timelines and deadlines.",
  "applicability-statements": "Statements of which controls apply, and why the others are excluded.",
  "iso27001-isms": "ISO/IEC 27001:2022 Statement of Applicability, risk treatment, clauses 4–10 and gaps.",
  engagements: "Engagements with independent auditors and the evidence shared with them.",
  "internal-audits": "Internal audits, management reviews and corrective actions for your compliance program.",
  "access-reviews": "Dated reviews of who can sign in to a system, with each keep or revoke decision and the removal that followed.",
  questionnaires: "Security questionnaires from customers, answered from a reusable answer library and published policies, then exported.",
  "scim": "Provision people and map identity provider groups to workspace roles.",
  "api-tokens": "Tokens that let scripts read status, push custom rule results or upload evidence.",
  "ai-assistants": "Connect Claude, ChatGPT or Cursor to this workspace with your own access. They change nothing unless you allow it.",
  inbox: "Events you chose to see in the app, newest first.",
  connectors: "The sources evidence is collected from, and their health.",
  "program-scope": "The systems, entities and environments the program covers.",
  responsibilities: "Who is accountable for each part of the security program.",
  "program-profile": "What the company is and runs, so setup suggests the frameworks and connectors that fit.",
  activity: "Who did what in this workspace, newest first.",
  "setup-check": "Sign-in, connectors, the HTTPS endpoint and evidence storage, tested live.",
  migrations: "Preview and run imports from another compliance platform, and review past reports.",
  "trust-center": "Published security documents and the public subprocessor list for external readers.",
  "google-workspace": "What Open Compliance reads from Google Workspace, when it runs and how its tests ran.",
  "google-cloud": "What Open Compliance reads from Google Cloud, when it runs and how its tests ran.",
  slack: "What Open Compliance reads from Slack, when it runs and how its tests ran.",
  "email-domains": "Checks senders, signing and spoofing rules (SPF, DKIM, DMARC).",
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
  pagerduty: "What Open Compliance reads from PagerDuty, when it runs and how its test ran.",
  bamboohr: "What Open Compliance reads from BambooHR, when it runs and how its tests ran.",
  deel: "What Open Compliance reads from Deel, when it runs and how its tests ran.",
  jira: "What Open Compliance reads from Jira Cloud, when it runs and how its tests ran.",
  linear: "What Open Compliance reads from Linear, when it runs and how its tests ran.",
  snyk: "What Open Compliance reads from Snyk, when it runs and how its tests ran.",
  "people-joins": "Screening and training files joined to the HR roster, and the checks they feed.",
  "processing-activities": "Record how the workspace processes personal data, with DPIA screening and review dates.",
  "data-subject-requests": "Log GDPR rights requests, track statutory deadlines, and export pseudonymized proof.",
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
    "inbox",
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
    "people-joins",
    "audits",
    "engagements",
    "findings",
    "internal-audits",
    "access-reviews",
    "questionnaires",
    "controls",
    "program-scope",
    "responsibilities",
    "program-profile",
    "risk-register",
    "incidents",
    "vendors",
    "changes",
    "applicability-statements",
    "policies",
    "people",
    "settings",
    "members",
    "scim",
    "api-tokens",
    "ai-assistants",
    "activity",
    "frameworks",
    "iso27001-isms",
    "hipaa-risk-assessment",
    "notifications",
    "migrations",
    "setup-check",
    "connectors",
    "connector-coverage",
    "assets",
    "tests",
    "prowler-scans",
    "privacy",
    "processing-activities",
    "data-subject-requests",
    "vulnerabilities",
    "trust-center",
  ],
  reviewer: [
    "my-work",
    "inbox",
    "evidence",
    "audits",
    "engagements",
    "internal-audits",
    "incidents",
    "vendors",
    "changes",
    "tests",
    "privacy",
    "data-subject-requests",
    "vulnerabilities",
    "settings",
    "notifications",
    "ai-assistants",
  ],
  tester: ["my-work", "inbox", "audits", "findings", "settings", "notifications", "ai-assistants"],
  participant: ["my-work", "inbox", "assigned-policies", "changes", "settings", "notifications", "ai-assistants"],
};

/**
 * The canonical outer rail map (IAN-601, DESIGN.md Navigation map, Check 16).
 * Adding a rail item or group requires product owner approval and an update to the navigation map.
 */
export const workflowNavGroups = [
  {
    id: "primary",
    title: "Workspace",
    isHeaderHidden: true,
    items: ["my-work", "overview"],
  },
  {
    id: "evidence",
    title: "Evidence",
    isHeaderHidden: false,
    items: ["evidence", "tests", "connectors", "vulnerabilities"],
  },
  {
    id: "program",
    title: "Program",
    isHeaderHidden: false,
    items: [
      "controls",
      "frameworks",
      "policies",
      "assigned-policies",
      "risk-register",
      "vendors",
      "incidents",
      "changes",
      "access-reviews",
      "internal-audits",
      "privacy",
    ],
  },
  {
    id: "audits",
    title: "Audits",
    isHeaderHidden: false,
    items: ["audits", "trust-center"],
  },
] as const satisfies readonly {
  id: string;
  title: string;
  isHeaderHidden: boolean;
  items: readonly ViewKey[];
}[];

/** Foot-pinned rail item rendered directly above the account row when the member can open Settings. */
export const pinnedFooterItem = "settings" as const satisfies ViewKey;

export type RailView = (typeof workflowNavGroups)[number]["items"][number];
/** The member's inbox: its own tile in the icon rail under Home, with the unread count as a pill; no section holds it. */
export const inboxItem = "inbox" as const satisfies ViewKey;

export type RailNavKey = RailView | typeof pinnedFooterItem | typeof inboxItem;

/** One icon per page in the section panels, plus the foot-pinned Settings and the inbox tile in the icon rail. */
export const viewIcons: Record<RailNavKey, NavIcon> = {
  inbox: InboxIcon,
  "my-work": "success",
  overview: HomeIcon,
  evidence: "copy",
  tests: TestsIcon,
  connectors: ConnectorsIcon,
  vulnerabilities: VulnerabilitiesIcon,
  controls: "check",
  frameworks: FrameworksIcon,
  policies: PoliciesIcon,
  "assigned-policies": "checkDouble",
  "risk-register": "warning",
  vendors: VendorsIcon,
  incidents: IncidentsIcon,
  changes: ChangesIcon,
  "access-reviews": AccessReviewsIcon,
  "internal-audits": "wrench",
  privacy: PrivacyIcon,
  audits: AuditsIcon,
  "trust-center": TrustCenterIcon,
  settings: SettingsIcon,
};

const ACTIVE_RAIL_KEY_BY_VIEW: Record<View, RailNavKey> = {
  "my-work": "my-work",
  inbox: "inbox",
  overview: "overview",
  evidence: "evidence",
  tests: "tests",
  connectors: "connectors",
  "connector-coverage": "connectors",
  assets: "connectors",
  "prowler-scans": "connectors",
  github: "connectors",
  "google-workspace": "connectors",
  "google-cloud": "connectors",
  slack: "connectors",
  "email-domains": "connectors",
  azure: "connectors",
  aws: "connectors",
  entra: "connectors",
  okta: "connectors",
  rippling: "connectors",
  jumpcloud: "connectors",
  supabase: "connectors",
  vercel: "connectors",
  cloudflare: "connectors",
  netlify: "connectors",
  heroku: "connectors",
  render: "connectors",
  digitalocean: "connectors",
  "mongodb-atlas": "connectors",
  intune: "connectors",
  "jamf-pro": "connectors",
  kandji: "connectors",
  "azure-devops": "connectors",
  bitbucket: "connectors",
  gitlab: "connectors",
  "crowdstrike-falcon": "connectors",
  "microsoft-defender-endpoint": "connectors",
  datadog: "connectors",
  knowbe4: "connectors",
  onepassword: "connectors",
  pagerduty: "connectors",
  bamboohr: "connectors",
  deel: "connectors",
  jira: "connectors",
  linear: "connectors",
  snyk: "connectors",
  "people-joins": "connectors",
  vulnerabilities: "vulnerabilities",
  controls: "controls",
  frameworks: "frameworks",
  "iso27001-isms": "frameworks",
  "hipaa-risk-assessment": "frameworks",
  "applicability-statements": "frameworks",
  policies: "policies",
  "assigned-policies": "assigned-policies",
  people: "policies",
  "risk-register": "risk-register",
  vendors: "vendors",
  incidents: "incidents",
  changes: "changes",
  privacy: "privacy",
  "data-subject-requests": "privacy",
  "processing-activities": "privacy",
  audits: "audits",
  engagements: "audits",
  "internal-audits": "audits",
  "access-reviews": "access-reviews",
  questionnaires: "audits",
  findings: "audits",
  "trust-center": "trust-center",
  settings: "settings",
  "setup-check": "settings",
  members: "settings",
  "scim": "settings",
  "api-tokens": "settings",
  "ai-assistants": "settings",
  notifications: "settings",
  "program-scope": "settings",
  responsibilities: "settings",
  "program-profile": "settings",
  "evidence-retention": "settings",
  activity: "settings",
  migrations: "settings",
};

/** Maps any workspace view to the outer rail item that stays selected while viewing it. */
export function activeRailKey(view: View | undefined): RailNavKey | undefined {
  return view ? ACTIVE_RAIL_KEY_BY_VIEW[view] : undefined;
}

export type ResolvedNavItem = {
  key: RailNavKey;
  label: string;
  href: string;
  icon: NavIcon;
  isSelected: boolean;
};

export type ResolvedNavGroup = {
  id: string;
  title: string;
  isHeaderHidden: boolean;
  items: ResolvedNavItem[];
};

export type ResolveWorkflowNavOptions = {
  search?: string;
  /** True when at least one privacy framework (`eu-gdpr`, `uk-gdpr`, `tr-kvkk`) is active. */
  privacyActive?: boolean;
  /** True when the workspace has at least one data subject request or processing activity. */
  hasPrivacyRecords?: boolean;
};

function resolveConnectorsRailHref(access: WorkspaceAccess): string | undefined {
  if (!isRoleRestricted(access, "connectors")) return workspaceHref("connectors");
  if (!isRoleRestricted(access, "connector-coverage")) return workspaceHref("connector-coverage");
  if (!isRoleRestricted(access, "assets")) return workspaceHref("assets");
  if (!isRoleRestricted(access, "prowler-scans")) return workspaceHref("prowler-scans");
  return undefined;
}

function shouldShowPrivacyRailItem(
  access: WorkspaceAccess,
  options: ResolveWorkflowNavOptions | undefined,
  selectedKey: RailNavKey | undefined,
): boolean {
  if (isRoleRestricted(access, "privacy")) return false;
  if (selectedKey === "privacy") return true;
  if (access.role === "operator" && reachesSection(access, "frameworkCounts")) {
    return Boolean(options?.privacyActive || options?.hasPrivacyRecords);
  }
  return true;
}

export function resolveWorkflowNavGroups(
  access: WorkspaceAccess,
  currentView: View | undefined,
  options?: ResolveWorkflowNavOptions,
): ResolvedNavGroup[] {
  const allowedViews = new Set<ViewKey>(
    roleViewKeys[access.role].filter((key) => !isRoleRestricted(access, key)),
  );
  const correctiveActions = currentView === "internal-audits"
    && resolveActiveSectionId(currentView, options?.search ?? "", access) === "corrective-actions";
  const selectedKey = correctiveActions ? "internal-audits" : activeRailKey(currentView);
  const showPrivacy = shouldShowPrivacyRailItem(access, options, selectedKey);
  const connectorsHref = resolveConnectorsRailHref(access);

  return workflowNavGroups
    .map((group) => {
      const items: ResolvedNavItem[] = [];
      for (const itemKey of group.items) {
        let href: string = views[itemKey].href;
        if (itemKey === "privacy") {
          if (!showPrivacy) continue;
        } else if (itemKey === "connectors") {
          if (!connectorsHref) continue;
          href = connectorsHref;
        } else if (!allowedViews.has(itemKey)) {
          continue;
        }
        if (itemKey === "audits" && !visibleAuditsSections(access).length) continue;
        // Only the corrective actions section of the shared governance view lives under Program.
        if (itemKey === "internal-audits") href = workspaceHref(itemKey, { section: "corrective-actions" });
        items.push({
          key: itemKey,
          label: itemKey === "internal-audits" ? "Corrective actions" : viewLabel(itemKey, access),
          href,
          icon: viewIcons[itemKey],
          isSelected: selectedKey === itemKey,
        });
      }
      return {
        id: group.id,
        title: group.title,
        isHeaderHidden: group.isHeaderHidden,
        items,
      };
    })
    .filter((group) => group.items.length > 0);
}

/** Resolves the foot-pinned Settings item above the account row when at least one Settings section is permitted. */
export function resolvePinnedSettingsItem(
  access: WorkspaceAccess,
  currentView: View | undefined,
): ResolvedNavItem | undefined {
  if (isRoleRestricted(access, pinnedFooterItem)) return undefined;
  return {
    key: pinnedFooterItem,
    label: views[pinnedFooterItem].label,
    href: views[pinnedFooterItem].href,
    icon: viewIcons[pinnedFooterItem],
    isSelected: activeRailKey(currentView) === pinnedFooterItem,
  };
}

const EVIDENCE_AREA_VIEWS: ReadonlySet<View> = new Set(["tests", "vulnerabilities"]);
const PROGRAM_AREA_VIEWS: ReadonlySet<View> = new Set([
  "controls",
  "frameworks",
  "policies",
  "people",
  "assigned-policies",
  "risk-register",
  "vendors",
  "incidents",
  "changes",
  "privacy",
]);
const SETTINGS_AREA_VIEWS: ReadonlySet<View> = new Set([
  "setup-check",
  "members",
  "scim",
  "api-tokens",
  "ai-assistants",
  "notifications",
  "program-scope",
  "responsibilities",
  "program-profile",
  "evidence-retention",
  "activity",
  "migrations",
]);

/**
 * Area-down breadcrumb segments for every workspace view (IAN-601):
 * - Root views (`Home`, `My work`) return `[]`.
 * - Area/record views return segments from the outer rail group down so `WayfindingBreadcrumbs`
 *   can deduplicate against any screen-supplied `<Breadcrumbs>` without repeating segments.
 */
export function areaBreadcrumbsForView(
  view: View | undefined,
  access: WorkspaceAccess | undefined,
): readonly BreadcrumbSegment[] {
  if (!view || view === "overview" || view === "my-work") return [];

  if (view === "evidence") {
    return [{ label: "Evidence", href: workspaceHref("evidence") }];
  }
  if (EVIDENCE_AREA_VIEWS.has(view)) {
    const key = view as ViewKey;
    return [{ label: "Evidence" }, { label: viewLabel(key, access), href: workspaceHref(key) }];
  }
  if (view === "connectors") {
    return [{ label: "Evidence" }, { label: "Connectors", href: workspaceHref("connectors") }];
  }
  if (view === "connector-coverage") {
    return [
      { label: "Evidence" },
      { label: "Connectors", href: workspaceHref("connectors") },
      { label: "Connector coverage", href: workspaceHref("connector-coverage") },
    ];
  }
  if (view === "assets") {
    return [
      { label: "Evidence" },
      { label: "Connectors", href: workspaceHref("connectors") },
      { label: "Assets", href: workspaceHref("assets") },
    ];
  }
  if (view === "prowler-scans") {
    return [
      { label: "Evidence" },
      { label: "Connectors", href: workspaceHref("connectors") },
      { label: "Prowler scans", href: workspaceHref("prowler-scans") },
    ];
  }

  if (view === "people") {
    // People opens from the Policies tabs and keeps Policies selected in the rail, so the way back reads above its title.
    return [
      { label: "Program" },
      { label: viewLabel("policies", access), href: workspaceHref("policies") },
      { label: viewLabel("people", access), href: workspaceHref("people") },
    ];
  }
  if (PROGRAM_AREA_VIEWS.has(view)) {
    const key = view as ViewKey;
    return [{ label: "Program" }, { label: viewLabel(key, access), href: workspaceHref(key) }];
  }
  if (view === "iso27001-isms") {
    return [
      { label: "Program" },
      { label: "Frameworks", href: workspaceHref("frameworks") },
      { label: "ISO/IEC 27001" },
    ];
  }
  if (view === "hipaa-risk-assessment") {
    // An assessment opens from the Risk assessment tab of the HIPAA Security Rule page.
    return [
      { label: "Program" },
      { label: "Frameworks", href: workspaceHref("frameworks") },
      { label: HIPAA_PACK_NAME, href: hipaaPackHref() },
      { label: "Risk assessment", href: registerHref() },
    ];
  }
  if (view === "applicability-statements") {
    return [
      { label: "Program" },
      { label: "Frameworks", href: workspaceHref("frameworks") },
      { label: "Applicability" },
    ];
  }

  if (view === "data-subject-requests" || view === "processing-activities") {
    return [
      { label: "Program" },
      { label: "Privacy", href: views.privacy.href },
      { label: viewLabel(view, access), href: workspaceHref(view) },
    ];
  }

  if (view === "audits") {
    return [{ label: "Audits" }];
  }
  if (view === "engagements") {
    return [
      { label: "Audits", href: views.audits.href },
      { label: "Audit engagements", href: workspaceHref("engagements") },
    ];
  }
  if (view === "internal-audits") {
    return [
      { label: "Audits", href: views.audits.href },
      { label: "Internal audits", href: workspaceHref("internal-audits") },
    ];
  }
  if (view === "findings") {
    return [
      { label: "Audits", href: views.audits.href },
      { label: "External findings", href: workspaceHref("findings") },
    ];
  }
  if (view === "access-reviews") {
    return [
      { label: "Program" },
      { label: "Access reviews", href: workspaceHref("access-reviews") },
    ];
  }
  if (view === "questionnaires") {
    return [
      { label: "Audits", href: views.audits.href },
      { label: "Security questionnaires", href: workspaceHref("questionnaires") },
    ];
  }
  if (view === "trust-center") {
    return [{ label: "Audits" }, { label: "Trust Center", href: workspaceHref("trust-center") }];
  }

  if (view === "settings") {
    return [{ label: "Settings" }];
  }
  if (SETTINGS_AREA_VIEWS.has(view)) {
    const key = view as ViewKey;
    return [
      { label: "Settings", href: views.settings.href },
      { label: viewLabel(key, access), href: workspaceHref(key) },
    ];
  }

  const provider = providerOfScreen(workspaceHref(view));
  if (provider) {
    return [
      { label: "Evidence" },
      { label: "Connectors", href: workspaceHref("connectors") },
      { label: providerDisplay[provider].label, href: workspaceHref(view) },
    ];
  }

  return [];
}
