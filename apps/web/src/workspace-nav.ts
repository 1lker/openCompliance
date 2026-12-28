import { i18n } from "./i18n";
import { translate } from "./i18n/controlsFrameworks";
import type { IconName } from "@astryxdesign/core/Icon";
import type { ComponentType, SVGProps } from "react";
import type { WorkspaceAccess } from "./api";
import { isAuditsView, resolveActiveSectionId, visibleAuditsSections } from "./audits/sections";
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
  PeopleIcon,
  PoliciesIcon,
  PrivacyIcon,
  SettingsIcon,
  TestsIcon,
  TrustCenterIcon,
  VendorsIcon,
  VulnerabilitiesIcon,
} from "./nav-icons";
import { isAreaHidden } from "./settings/hiddenAreas";
import { workspaceHref } from "./routes/paths";
import type { BreadcrumbSegment } from "./ui/layout/PageHostContext";
import { reachesSection } from "./workspace-session/capabilities";
import { isRoleRestricted, roleStartView } from "./workspace-session/selectors";

const t = i18n.getFixedT(null, "shell-home");

export const roleLabels: Record<WorkspaceAccess["role"], string> = {
  get operator() { return t("nav.operator"); },
  get reviewer() { return t("nav.reviewer"); },
  get tester() { return t("nav.tester"); },
  get participant() { return t("nav.participant"); },
};

/** Privacy framework IDs whose activation enables the conditional Privacy rail item (IAN-601). */
export const PRIVACY_FRAMEWORK_IDS: ReadonlySet<string> = new Set([
  "eu-gdpr",
  "uk-gdpr",
  "tr-kvkk",
]);

export const views = {
  "my-work": { get label() { return t("nav.myWork"); }, href: workspaceHref("my-work") },
  inbox: { get label() { return t("nav.inbox"); }, href: workspaceHref("inbox") },
  overview: { get label() { return t("nav.overview"); }, href: "/" },
  evidence: { get label() { return t("nav.evidence"); }, href: workspaceHref("evidence") },
  "evidence-retention": { get label() { return t("nav.evidenceRetention"); }, href: workspaceHref("evidence-retention") },
  "google-workspace": { get label() { return t("nav.googleWorkspace"); }, href: workspaceHref("google-workspace") },
  "google-cloud": { get label() { return t("nav.googleCloud"); }, href: workspaceHref("google-cloud") },
  slack: { get label() { return t("nav.slack"); }, href: workspaceHref("slack") },
  "email-domains": { get label() { return t("nav.emailDomains"); }, href: workspaceHref("email-domains") },
  websites: { get label() { return t("nav.websites"); }, href: workspaceHref("websites") },
  azure: { get label() { return t("nav.azure"); }, href: workspaceHref("azure") },
  aws: { get label() { return t("nav.aWS"); }, href: workspaceHref("aws") },
  entra: { get label() { return t("nav.microsoftEntraID"); }, href: workspaceHref("entra") },
  okta: { get label() { return t("nav.okta"); }, href: workspaceHref("okta") },
  rippling: { get label() { return t("nav.rippling"); }, href: workspaceHref("rippling") },
  jumpcloud: { get label() { return t("nav.jumpCloud"); }, href: workspaceHref("jumpcloud") },
  supabase: { get label() { return t("nav.supabase"); }, href: workspaceHref("supabase") },
  vercel: { get label() { return t("nav.vercel"); }, href: workspaceHref("vercel") },
  cloudflare: { get label() { return t("nav.cloudflare"); }, href: workspaceHref("cloudflare") },
  netlify: { get label() { return t("nav.netlify"); }, href: workspaceHref("netlify") },
  render: { get label() { return t("nav.render"); }, href: workspaceHref("render") },
  digitalocean: { get label() { return t("nav.digitalOcean"); }, href: workspaceHref("digitalocean") },
  "mongodb-atlas": { get label() { return t("nav.mongoDBAtlas"); }, href: workspaceHref("mongodb-atlas") },
  intune: { get label() { return t("nav.microsoftIntune"); }, href: workspaceHref("intune") },
  "jamf-pro": { get label() { return t("nav.jamfPro"); }, href: workspaceHref("jamf-pro") },
  kandji: { get label() { return t("nav.kandjiIru"); }, href: workspaceHref("kandji") },
  "azure-devops": { get label() { return t("nav.azureDevOps"); }, href: workspaceHref("azure-devops") },
  bitbucket: { get label() { return t("nav.bitbucketCloud"); }, href: workspaceHref("bitbucket") },
  gitlab: { get label() { return t("nav.gitLab"); }, href: workspaceHref("gitlab") },
  "crowdstrike-falcon": { get label() { return t("nav.crowdStrikeFalcon"); }, href: workspaceHref("crowdstrike-falcon") },
  "microsoft-defender-endpoint": { get label() { return t("nav.microsoftDefenderForEndpoint"); }, href: workspaceHref("microsoft-defender-endpoint") },
  datadog: { get label() { return t("nav.datadog"); }, href: workspaceHref("datadog") },
  knowbe4: { get label() { return t("nav.knowBe4"); }, href: workspaceHref("knowbe4") },
  onepassword: { get label() { return t("states.1Password"); }, href: workspaceHref("onepassword") },
  pagerduty: { get label() { return t("nav.pagerDuty"); }, href: workspaceHref("pagerduty") },
  bamboohr: { get label() { return t("nav.bambooHR"); }, href: workspaceHref("bamboohr") },
  deel: { get label() { return t("nav.deel"); }, href: workspaceHref("deel") },
  jira: { get label() { return t("nav.jiraCloud"); }, href: workspaceHref("jira") },
  linear: { get label() { return t("nav.linear"); }, href: workspaceHref("linear") },
  snyk: { get label() { return t("nav.snyk"); }, href: workspaceHref("snyk") },
  fleet: { get label() { return t("nav.fleet"); }, href: workspaceHref("fleet") },
  personio: { get label() { return t("nav.personio"); }, href: workspaceHref("personio") },
  hibob: { get label() { return t("nav.hibob"); }, href: workspaceHref("hibob") },
  auth0: { get label() { return t("nav.auth0"); }, href: workspaceHref("auth0") },
  tailscale: { get label() { return t("nav.tailscale"); }, href: workspaceHref("tailscale") },
  sentinelone: { get label() { return t("nav.sentinelone"); }, href: workspaceHref("sentinelone") },
  oci: { get label() { return t("nav.oci"); }, href: workspaceHref("oci") },
  anthropic: { get label() { return t("nav.anthropic"); }, href: workspaceHref("anthropic") },
  openai: { get label() { return t("nav.openai"); }, href: workspaceHref("openai") },
  clerk: { get label() { return t("nav.clerk"); }, href: workspaceHref("clerk") },
  doppler: { get label() { return t("nav.doppler"); }, href: workspaceHref("doppler") },
  hetzner: { get label() { return t("nav.hetzner"); }, href: workspaceHref("hetzner") },
  terraform: { get label() { return t("nav.terraform"); }, href: workspaceHref("terraform") },
  kubernetes: { get label() { return t("nav.kubernetes"); }, href: workspaceHref("kubernetes") },
  sentry: { get label() { return t("nav.sentry"); }, href: workspaceHref("sentry") },
  posthog: { get label() { return t("nav.posthog"); }, href: workspaceHref("posthog") },
  notion: { get label() { return t("nav.notion"); }, href: workspaceHref("notion") },
  confluence: { get label() { return t("nav.confluence"); }, href: workspaceHref("confluence") },
  zendesk: { get label() { return t("nav.zendesk"); }, href: workspaceHref("zendesk") },
  "sophos-central": { get label() { return t("nav.sophosCentral"); }, href: workspaceHref("sophos-central") },
  snowflake: { get label() { return t("nav.snowflake"); }, href: workspaceHref("snowflake") },
  "tenable-vm": { get label() { return t("nav.tenableVm"); }, href: workspaceHref("tenable-vm") },
  "qualys-vmdr": { get label() { return t("nav.qualysVmdr"); }, href: workspaceHref("qualys-vmdr") },
  "people-joins": { get label() { return t("nav.peopleJoins"); }, href: workspaceHref("people-joins") },
  audits: { get label() { return t("nav.audits"); }, href: workspaceHref("audits") },
  engagements: { get label() { return t("nav.auditEngagements"); }, href: workspaceHref("engagements") },
  findings: { get label() { return t("nav.externalFindings"); }, href: workspaceHref("findings") },
  "internal-audits": { get label() { return t("nav.internalAudits"); }, href: workspaceHref("internal-audits") },
  "access-reviews": { get label() { return t("nav.accessReviews"); }, href: workspaceHref("access-reviews") },
  questionnaires: { get label() { return t("nav.securityQuestionnaires"); }, href: workspaceHref("questionnaires") },
  trends: { get label() { return t("nav.trends"); }, href: workspaceHref("trends") },
  "soc2-documents": { get label() { return t("nav.soc2Documents"); }, href: workspaceHref("soc2-documents") },
  controls: { get label() { return translate("controls"); }, href: workspaceHref("controls") },
  "program-scope": { get label() { return t("nav.programScope"); }, href: workspaceHref("program-scope") },
  responsibilities: { get label() { return t("nav.responsibilities"); }, href: workspaceHref("responsibilities") },
  "program-profile": { get label() { return t("nav.companyProfile"); }, href: workspaceHref("program-profile") },
  "risk-register": { get label() { return t("nav.risks"); }, href: workspaceHref("risk-register") },
  "governance": { get label() { return i18n.t("governance.title"); }, href: workspaceHref("governance") },
  incidents: { get label() { return t("nav.incidents"); }, href: workspaceHref("incidents") },
  vendors: { get label() { return t("nav.vendors"); }, href: workspaceHref("vendors") },
  changes: { get label() { return t("nav.changes"); }, href: workspaceHref("changes") },
  "applicability-statements": { get label() { return t("nav.statementOfApplicability"); }, href: workspaceHref("applicability-statements") },
  policies: { get label() { return t("nav.policies"); }, href: workspaceHref("policies") },
  people: { get label() { return t("nav.people"); }, href: workspaceHref("people") },
  "assigned-policies": { get label() { return t("nav.assignedPolicies"); }, href: workspaceHref("assigned-policies") },
  settings: { get label() { return t("nav.settings"); }, href: workspaceHref("settings") },
  members: { get label() { return t("nav.members"); }, href: workspaceHref("members") },
  "scim": { get label() { return i18n.t("settings.sections.scim"); }, href: workspaceHref("scim") },
  "api-tokens": { get label() { return t("nav.apiTokens"); }, href: workspaceHref("api-tokens") },
  "ai-assistants": { get label() { return t("nav.aiAssistants"); }, href: workspaceHref("ai-assistants") },
  activity: { get label() { return t("nav.activityLog"); }, href: workspaceHref("activity") },
  frameworks: { get label() { return translate("frameworks"); }, href: workspaceHref("frameworks") },
  "iso27001-isms": { get label() { return t("nav.iso27001Isms"); }, href: workspaceHref("iso27001-isms") },
  "hipaa-risk-assessment": { get label() { return t("nav.hipaaRiskAssessment"); }, href: workspaceHref("hipaa-risk-assessment") },
  "setup-check": { get label() { return t("nav.workspace"); }, href: workspaceHref("setup-check") },
  migrations: { get label() { return t("nav.import"); }, href: workspaceHref("migrations") },
  connectors: { get label() { return t("nav.connectors"); }, href: workspaceHref("connectors") },
  notifications: { get label() { return t("nav.notifications"); }, href: workspaceHref("notifications") },
  tests: { get label() { return t("nav.tests"); }, href: workspaceHref("tests") },
  "prowler-scans": { get label() { return t("nav.prowler"); }, href: workspaceHref("prowler-scans") },
  "task-sync": { get label() { return t("nav.taskSync"); }, href: workspaceHref("task-sync") },
  "connector-coverage": { get label() { return t("nav.connectorCoverage"); }, href: workspaceHref("connector-coverage") },
  assets: { get label() { return t("nav.assets"); }, href: workspaceHref("assets") },
  privacy: { get label() { return t("nav.privacy"); }, href: workspaceHref("privacy") },
  "cookie-banner": { get label() { return i18n.t("cookies.name"); }, href: workspaceHref("cookie-banner") },
  "dpias": { get label() { return t("nav.dpiaAssessments"); }, href: workspaceHref("dpias") },
  "transfer-assessments": { get label() { return t("nav.transferAssessments"); }, href: workspaceHref("transfer-assessments") },
  "processing-activities": { get label() { return t("nav.processingActivities"); }, href: workspaceHref("processing-activities") },
  "data-subject-requests": { get label() { return t("nav.dataSubjectRequests"); }, href: workspaceHref("data-subject-requests") },
  vulnerabilities: { get label() { return t("nav.vulnerabilities"); }, href: workspaceHref("vulnerabilities") },
  "trust-center": { get label() { return t("nav.trustCenter"); }, href: workspaceHref("trust-center") },
} as const;

export type ViewKey = keyof typeof views;

/** The link to the screen a member starts on after sign-in (`roleStartView`). */
export function startHref(access: WorkspaceAccess): string {
  return views[roleStartView(access)].href;
}

/** An operator starts on Home at `/`; the public demo keeps the overview of recorded checks there. */

/** A view's navigation label and page title for the signed-in member. */
export function viewLabel(key: ViewKey, access: WorkspaceAccess | undefined): string {
  return key === "overview" && access?.role === "operator" ? t("nav.home") : views[key].label;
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
    "websites",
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
    "personio",
    "hibob",
    "auth0",
    "tailscale",
    "sentinelone",
    "oci",
    "anthropic",
    "openai",
    "clerk",
    "doppler",
    "hetzner",
    "terraform",
    "kubernetes",
    "sentry",
    "posthog",
    "notion",
    "confluence",
    "zendesk",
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
    "trends",
    "soc2-documents",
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
    "task-sync",
    "privacy",
    "cookie-banner",
    "processing-activities",
    "dpias",
    "transfer-assessments",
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
    "dpias",
    "transfer-assessments",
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
    get title() { return t("nav.workspace"); },
    isHeaderHidden: true,
    items: ["my-work", "overview"],
  },
  {
    id: "evidence",
    get title() { return t("nav.evidence"); },
    isHeaderHidden: false,
    items: ["evidence", "tests", "connectors", "vulnerabilities"],
  },
  {
    id: "program",
    get title() { return t("nav.program"); },
    isHeaderHidden: false,
    items: [
      "controls",
      "frameworks",
      "policies",
      "assigned-policies",
      "people",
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
    get title() { return t("nav.audits"); },
    isHeaderHidden: false,
    items: ["audits", "trust-center"],
  },
] as const satisfies readonly {
  id: string;
  title: string;
  isHeaderHidden: boolean;
  items: readonly ViewKey[];
}[];

/**
 * The optional areas a workspace may switch off (Settings, Features), in the rail's order; the
 * server keeps the same list (`HIDEABLE_AREAS`). Every other area is part of every program and always stays. An area
 * switched off only leaves the rail: its pages still open by address, and its records stay.
 */
export const HIDEABLE_AREAS = [
  "vulnerabilities",
  "governance",
  "changes",
  "internal-audits",
  "privacy",
  "soc2-documents",
  "questionnaires",
  "findings",
  "trust-center",
] as const satisfies readonly ViewKey[];

export type HideableArea = (typeof HIDEABLE_AREAS)[number];

/** An optional area's name, as the menu or its tab writes it; the governance registers go together under one name. */
export function areaLabel(area: HideableArea): string {
  return area === "internal-audits" ? t("nav.internalAuditsArea") : views[area].label;
}

/** The name of an area the server names, or nothing for one this version does not know. */
export function knownAreaLabel(id: string): string | undefined {
  const area = HIDEABLE_AREAS.find((known) => known === id);
  return area && areaLabel(area);
}

/** The optional area `view` belongs to, if the workspace may switch it off. */
export function areaOfView(view: View | undefined): HideableArea | undefined {
  const key = activeRailKey(view);
  // An Audits tab is an area of its own; every other page belongs to the area its menu item names.
  return HIDEABLE_AREAS.find((area) => area === view) ?? HIDEABLE_AREAS.find((area) => area === key);
}

/** True when the workspace switched the view's area off for this member. */
export function isAreaOff(access: WorkspaceAccess, hiddenAreas: readonly string[] | undefined, view: View | undefined): boolean {
  const area = areaOfView(view);
  return area !== undefined && isAreaHidden(access, hiddenAreas, area);
}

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
  people: PeopleIcon,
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
  "task-sync": "connectors",
  github: "connectors",
  "google-workspace": "connectors",
  "google-cloud": "connectors",
  slack: "connectors",
  "email-domains": "connectors",
  websites: "connectors",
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
  personio: "connectors",
  hibob: "connectors",
  auth0: "connectors",
  tailscale: "connectors",
  sentinelone: "connectors",
  oci: "connectors",
  anthropic: "connectors",
  openai: "connectors",
  clerk: "connectors",
  doppler: "connectors",
  hetzner: "connectors",
  terraform: "connectors",
  kubernetes: "connectors",
  sentry: "connectors",
  posthog: "connectors",
  notion: "connectors",
  confluence: "connectors",
  zendesk: "connectors",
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
  people: "people",
  "risk-register": "risk-register",
  "governance": "governance",
  vendors: "vendors",
  incidents: "incidents",
  changes: "changes",
  privacy: "privacy",
  "data-subject-requests": "privacy",
  "cookie-banner": "privacy",
  "dpias": "privacy",
  "transfer-assessments": "privacy",
  "processing-activities": "privacy",
  audits: "audits",
  engagements: "audits",
  "internal-audits": "audits",
  "access-reviews": "access-reviews",
  questionnaires: "audits",
  trends: "audits",
  "soc2-documents": "audits",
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

/** Pages that belong to one framework, reached from its page: a workspace that does not use it has nothing there. */
const FRAMEWORK_RECORD_VIEWS: ReadonlySet<ViewKey> = new Set(["iso27001-isms", "hipaa-risk-assessment"]);

export type InnerPage = { id: string; label: string; href: string; area: ResolvedNavItem; isCurrent: boolean };

/**
 * The pages the member may open inside an area their sidebar shows, each with that area's item. Audits lists its tabs,
 * Settings lists its own sections, and a connector's screen opens from Connectors. A page the area's own item already
 * opens is left out.
 */
export function innerPages(
  access: WorkspaceAccess,
  groups: readonly ResolvedNavGroup[],
  view: View | undefined,
  search: string,
  hiddenAreas: readonly string[] | undefined,
): InnerPage[] {
  const areas = new Map(groups.flatMap((group) => group.items.map((item) => [item.key, item] as const)));
  const audits = areas.get("audits");
  const currentTab = view && isAuditsView(view) ? resolveActiveSectionId(view, search, access) : undefined;
  const auditTabs = audits
    ? visibleAuditsSections(access, hiddenAreas, currentTab)
      .filter((section) => section.href !== audits.href)
      .map(({ id, label, href }) => ({ id: `audits:${id}`, label, href, area: audits, isCurrent: id === currentTab }))
    : [];
  const pages = roleViewKeys[access.role].flatMap((key) => {
    const area = areas.get(ACTIVE_RAIL_KEY_BY_VIEW[key]);
    return area && area.key !== key && views[key].href !== area.href && !isAuditsView(key) && !FRAMEWORK_RECORD_VIEWS.has(key) && !Object.hasOwn(viewIcons, key)
      && !providerOfScreen(workspaceHref(key)) && !isRoleRestricted(access, key)
      ? [{ id: key, label: viewLabel(key, access), href: views[key].href, area, isCurrent: key === view }]
      : [];
  });
  return [...auditTabs, ...pages];
}

export type ResolveWorkflowNavOptions = {
  search?: string;
  /** True when at least one privacy framework (`eu-gdpr`, `uk-gdpr`, `tr-kvkk`) is active. */
  privacyActive?: boolean;
  /** True when the workspace has at least one data subject request or processing activity. */
  hasPrivacyRecords?: boolean;
  /** The areas the workspace chose not to use; the one being viewed stays in the rail. */
  hiddenAreas?: readonly string[];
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
        if (selectedKey !== itemKey && isAreaOff(access, options?.hiddenAreas, itemKey)) continue;
        let href: string = views[itemKey].href;
        if (itemKey === "privacy") {
          if (!showPrivacy) continue;
        } else if (itemKey === "connectors") {
          if (!connectorsHref) continue;
          href = connectorsHref;
        } else if (!allowedViews.has(itemKey)) {
          continue;
        }
        if (itemKey === "audits") {
          const [first] = visibleAuditsSections(access, options?.hiddenAreas);
          if (!first && selectedKey !== itemKey) continue;
          // `/audits` opens the member's first section, which may be one that is off.
          if (first && first.id !== visibleAuditsSections(access)[0]?.id) href = first.href;
        }
        // Only the corrective actions section of the shared governance view lives under Program.
        if (itemKey === "internal-audits") href = workspaceHref(itemKey, { section: "corrective-actions" });
        items.push({
          key: itemKey,
          label: itemKey === "internal-audits" ? t("nav.correctiveActions") : viewLabel(itemKey, access),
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
  /** The view shows its corrective actions, which stand under Program and not under Audits. */
  correctiveActions = false,
): readonly BreadcrumbSegment[] {
  if (!view || view === "overview" || view === "my-work") return [];

  if (view === "evidence") {
    return [{ label: t("nav.evidence"), href: workspaceHref("evidence") }];
  }
  if (EVIDENCE_AREA_VIEWS.has(view)) {
    const key = view as ViewKey;
    return [{ label: t("nav.evidence") }, { label: viewLabel(key, access), href: workspaceHref(key) }];
  }
  if (view === "connectors") {
    return [{ label: t("nav.evidence") }, { label: t("nav.connectors"), href: workspaceHref("connectors") }];
  }
  if (view === "connector-coverage") {
    return [
      { label: t("nav.evidence") },
      { label: t("nav.connectors"), href: workspaceHref("connectors") },
      { label: t("nav.connectorCoverage"), href: workspaceHref("connector-coverage") },
    ];
  }
  if (view === "assets") {
    return [
      { label: t("nav.evidence") },
      { label: t("nav.connectors"), href: workspaceHref("connectors") },
      { label: t("nav.assets"), href: workspaceHref("assets") },
    ];
  }
  if (view === "prowler-scans") {
    return [
      { label: t("nav.evidence") },
      { label: t("nav.connectors"), href: workspaceHref("connectors") },
      { label: t("nav.prowler"), href: workspaceHref("prowler-scans") },
    ];
  }
  if (view === "task-sync") {
    return [
      { label: t("nav.evidence") },
      { label: t("nav.connectors"), href: workspaceHref("connectors") },
      { label: t("nav.taskSync"), href: workspaceHref("task-sync") },
    ];
  }

  if (PROGRAM_AREA_VIEWS.has(view)) {
    const key = view as ViewKey;
    return [{ label: t("nav.program") }, { label: viewLabel(key, access), href: workspaceHref(key) }];
  }
  if (view === "iso27001-isms") {
    return [
      { label: t("nav.program") },
      { label: translate("frameworks"), href: workspaceHref("frameworks") },
      { label: t("nav.isoIec27001") },
    ];
  }
  if (view === "hipaa-risk-assessment") {
    // An assessment opens from the Risk assessment tab of the HIPAA Security Rule page.
    return [
      { label: t("nav.program") },
      { label: translate("frameworks"), href: workspaceHref("frameworks") },
      { label: HIPAA_PACK_NAME, href: hipaaPackHref() },
      { label: t("nav.riskAssessment"), href: registerHref() },
    ];
  }
  if (view === "applicability-statements") {
    return [
      { label: t("nav.program") },
      { label: translate("frameworks"), href: workspaceHref("frameworks") },
      { label: t("nav.applicability") },
    ];
  }

  if (view === "data-subject-requests" || view === "dpias" || view === "transfer-assessments" || view === "cookie-banner" || view === "processing-activities") {
    return [
      { label: t("nav.program") },
      { label: t("nav.privacy"), href: views.privacy.href },
      { label: viewLabel(view, access), href: workspaceHref(view) },
    ];
  }

  if (view === "audits") {
    return [{ label: t("nav.audits") }];
  }
  if (view === "engagements") {
    return [
      { label: t("nav.audits"), href: views.audits.href },
      { label: t("nav.auditEngagements"), href: workspaceHref("engagements") },
    ];
  }
  if (view === "internal-audits" && correctiveActions) {
    return [
      { label: t("nav.program") },
      { label: t("nav.correctiveActions"), href: workspaceHref("internal-audits", { section: "corrective-actions" }) },
    ];
  }
  if (view === "internal-audits") {
    return [
      { label: t("nav.audits"), href: views.audits.href },
      { label: t("nav.internalAudits"), href: workspaceHref("internal-audits") },
    ];
  }
  if (view === "findings") {
    return [
      { label: t("nav.audits"), href: views.audits.href },
      { label: t("nav.externalFindings"), href: workspaceHref("findings") },
    ];
  }
  if (view === "access-reviews") {
    return [
      { label: t("nav.program") },
      { label: t("nav.accessReviews"), href: workspaceHref("access-reviews") },
    ];
  }
  if (view === "trends") {
    return [
      { label: t("nav.audits"), href: views.audits.href },
      { label: t("nav.trends"), href: workspaceHref("trends") },
    ];
  }
  if (view === "questionnaires") {
    return [
      { label: t("nav.audits"), href: views.audits.href },
      { label: t("nav.securityQuestionnaires"), href: workspaceHref("questionnaires") },
    ];
  }
  if (view === "soc2-documents") {
    return [
      { label: t("nav.audits"), href: views.audits.href },
      { label: t("nav.soc2Documents"), href: workspaceHref("soc2-documents") },
    ];
  }
  if (view === "trust-center") {
    return [{ label: t("nav.trustCenter") }];
  }

  if (view === "settings") {
    return [{ label: t("nav.settings") }];
  }
  if (SETTINGS_AREA_VIEWS.has(view)) {
    const key = view as ViewKey;
    return [
      { label: t("nav.settings"), href: views.settings.href },
      { label: viewLabel(key, access), href: workspaceHref(key) },
    ];
  }

  const provider = providerOfScreen(workspaceHref(view));
  if (provider) {
    return [
      { label: t("nav.evidence") },
      { label: t("nav.connectors"), href: workspaceHref("connectors") },
      { label: providerDisplay[provider].label, href: workspaceHref(view) },
    ];
  }

  return [];
}
