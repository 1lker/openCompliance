import { i18n } from "./i18n";
import { translate } from "./i18n/controlsFrameworks";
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
  GovernanceIcon,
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
  fleet: { label: "Fleet", href: workspaceHref("fleet") },
  "sophos-central": { label: "Sophos Central", href: workspaceHref("sophos-central") },
  snowflake: { label: "Snowflake", href: workspaceHref("snowflake") },
  "tenable-vm": { label: "Tenable VM", href: workspaceHref("tenable-vm") },
  "qualys-vmdr": { label: "Qualys VMDR", href: workspaceHref("qualys-vmdr") },
  "people-joins": { label: "People joins", href: workspaceHref("people-joins") },
  audits: { label: "Audits", href: workspaceHref("audits") },
  engagements: { label: "Audit engagements", href: workspaceHref("engagements") },
  findings: { label: "External findings", href: workspaceHref("findings") },
  "internal-audits": { label: "Internal audits", href: workspaceHref("internal-audits") },
  "access-reviews": { label: "Access reviews", href: workspaceHref("access-reviews") },
  questionnaires: { label: "Security questionnaires", href: workspaceHref("questionnaires") },
  controls: { get label() { return translate("controls"); }, href: workspaceHref("controls") },
  "program-scope": { label: "Program scope", href: workspaceHref("program-scope") },
  responsibilities: { label: "Responsibilities", href: workspaceHref("responsibilities") },
  "program-profile": { label: "Company profile", href: workspaceHref("program-profile") },
  "risk-register": { label: "Risks", href: workspaceHref("risk-register") },
  "governance": { get label() { return i18n.t("governance.title"); }, href: workspaceHref("governance") },
  incidents: { label: "Incidents", href: workspaceHref("incidents") },
  vendors: { label: "Vendors", href: workspaceHref("vendors") },
  changes: { label: "Changes", href: workspaceHref("changes") },
  "applicability-statements": { label: "Statement of Applicability", href: workspaceHref("applicability-statements") },
  policies: { label: "Policies", href: workspaceHref("policies") },
  people: { label: "People", href: workspaceHref("people") },
  "assigned-policies": { label: "Assigned policies", href: workspaceHref("assigned-policies") },
  settings: { label: "Settings", href: workspaceHref("settings") },
  members: { label: "Members", href: workspaceHref("members") },
  "scim": { get label() { return i18n.t("settings.sections.scim"); }, href: workspaceHref("scim") },
  "api-tokens": { label: "API tokens", href: workspaceHref("api-tokens") },
  "ai-assistants": { label: "AI assistants", href: workspaceHref("ai-assistants") },
  activity: { label: "Activity log", href: workspaceHref("activity") },
  frameworks: { get label() { return translate("frameworks"); }, href: workspaceHref("frameworks") },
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
  "cookie-banner": { get label() { return i18n.t("cookies.name"); }, href: workspaceHref("cookie-banner") },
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
    "fleet",
    "sophos-central",
    "snowflake",
    "tenable-vm",
    "qualys-vmdr",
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
    "governance",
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
    "cookie-banner",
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
      "governance",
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
/** The member's inbox: its own row in the sidebar's Overview group, with the unread count at the row's end; no section holds it. */
export const inboxItem = "inbox" as const satisfies ViewKey;

export type RailNavKey = RailView | typeof pinnedFooterItem | typeof inboxItem;

/** One icon per page (the command menu lists them), plus the foot-pinned Settings and the inbox. */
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
  "governance": GovernanceIcon,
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
  fleet: "connectors",
  "sophos-central": "connectors",
  snowflake: "connectors",
  "tenable-vm": "connectors",
  "qualys-vmdr": "connectors",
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
  "governance": "governance",
  vendors: "vendors",
  incidents: "incidents",
  changes: "changes",
  privacy: "privacy",
  "data-subject-requests": "privacy",
  "cookie-banner": "privacy",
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
  "governance",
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
      { label: translate("frameworks"), href: workspaceHref("frameworks") },
      { label: "ISO/IEC 27001" },
    ];
  }
  if (view === "hipaa-risk-assessment") {
    // An assessment opens from the Risk assessment tab of the HIPAA Security Rule page.
    return [
      { label: "Program" },
      { label: translate("frameworks"), href: workspaceHref("frameworks") },
      { label: HIPAA_PACK_NAME, href: hipaaPackHref() },
      { label: "Risk assessment", href: registerHref() },
    ];
  }
  if (view === "applicability-statements") {
    return [
      { label: "Program" },
      { label: translate("frameworks"), href: workspaceHref("frameworks") },
      { label: "Applicability" },
    ];
  }

  if (view === "data-subject-requests" || view === "cookie-banner" || view === "processing-activities") {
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
