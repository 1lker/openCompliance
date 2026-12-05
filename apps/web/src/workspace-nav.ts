import type { IconName } from "@astryxdesign/core/Icon";
import type { ComponentType, SVGProps } from "react";
import type { WorkspaceAccess } from "./api";
import { ApplicabilityIcon, AwsIcon, AzureIcon, ConnectorCoverageIcon, ConnectorsIcon, EmailDomainsIcon, EntraIcon, FrameworksIcon, GoogleCloudIcon, GoogleWorkspaceIcon, MembersIcon, NotificationsIcon, OktaIcon, PoliciesIcon, SetupCheckIcon, SlackIcon, TestsIcon, VendorsIcon } from "./nav-icons";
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
  "google-workspace": { label: "Google Workspace", href: workspaceHref("google-workspace") },
  "google-cloud": { label: "Google Cloud", href: workspaceHref("google-cloud") },
  slack: { label: "Slack", href: workspaceHref("slack") },
  "email-domains": { label: "Email domains", href: workspaceHref("email-domains") },
  azure: { label: "Azure connection", href: workspaceHref("azure") },
  aws: { label: "AWS account", href: workspaceHref("aws") },
  entra: { label: "Microsoft Entra ID", href: workspaceHref("entra") },
  okta: { label: "Okta", href: workspaceHref("okta") },
  engagements: { label: "Audit engagements", href: workspaceHref("engagements") },
  findings: { label: "External findings", href: workspaceHref("findings") },
  controls: { label: "Controls", href: workspaceHref("controls") },
  "program-scope": { label: "Program scope", href: workspaceHref("program-scope") },
  "risk-register": { label: "Risk register", href: workspaceHref("risk-register") },
  vendors: { label: "Vendors", href: workspaceHref("vendors") },
  "applicability-statements": { label: "Statement of Applicability", href: workspaceHref("applicability-statements") },
  policies: { label: "Policies", href: workspaceHref("policies") },
  "assigned-policies": { label: "Assigned policies", href: workspaceHref("assigned-policies") },
  members: { label: "Members", href: workspaceHref("members") },
  activity: { label: "Activity", href: workspaceHref("activity") },
  frameworks: { label: "Frameworks", href: workspaceHref("frameworks") },
  "setup-check": { label: "Setup check", href: workspaceHref("setup-check") },
  connectors: { label: "Connectors", href: workspaceHref("connectors") },
  notifications: { label: "Notifications", href: workspaceHref("notifications") },
  tests: { label: "Tests", href: workspaceHref("tests") },
  "connector-coverage": { label: "Connector coverage", href: workspaceHref("connector-coverage") },
} as const;

export type ViewKey = keyof typeof views;

/** The link to the screen a member starts on after sign-in (`roleStartView`). */
export function startHref(access: WorkspaceAccess): string {
  return views[roleStartView(access)].href;
}

/** An operator starts on Home at `/`; every other role keeps the overview of recorded checks there. */
const OPERATOR_HOME_LABEL = "Home";

/** A view's navigation label and page title for the signed-in member. */
export function viewLabel(key: ViewKey, access: WorkspaceAccess | undefined): string {
  return key === "overview" && access?.role === "operator" ? OPERATOR_HOME_LABEL : views[key].label;
}
export type View = ViewKey | "github";

/**
 * DESIGN.md 4.7: the one line a view's header shows under its title. A view that is not listed draws its own line
 * (My work, Notifications, Policies, External findings, Frameworks, Tests, Connector coverage, Google Workspace) or has none yet.
 */
const viewDescriptions: Partial<Record<View, string>> = {
  evidence: "Check results from your connected sources, newest first.",
  controls: "The controls you operate, with their owners, evidence and review dates.",
  "risk-register": "Risks to the program, with their owners, ratings and treatment.",
  "applicability-statements": "Statements of which controls apply, and why the others are excluded.",
  engagements: "Engagements with independent auditors and the evidence shared with them.",
  members: "People who can sign in to this workspace, and their roles.",
  connectors: "The sources evidence is collected from, and their health.",
  "program-scope": "The systems, entities and environments the program covers.",
  activity: "Who did what in this workspace, newest first.",
  "setup-check": "Sign-in, connectors, the HTTPS endpoint and evidence storage, tested live.",
};

export function viewDescription(key: View): string | undefined {
  return viewDescriptions[key];
}

export type NavIcon = IconName | ComponentType<SVGProps<SVGSVGElement>>;

export const viewIcons: Record<View, NavIcon> = {
  "my-work": "success",
  overview: "viewColumns",
  evidence: "copy",
  github: "wrench",
  "google-workspace": GoogleWorkspaceIcon,
  "google-cloud": GoogleCloudIcon,
  slack: SlackIcon,
  "email-domains": EmailDomainsIcon,
  azure: AzureIcon,
  aws: AwsIcon,
  entra: EntraIcon,
  okta: OktaIcon,
  controls: "check",
  "program-scope": "funnel",
  "risk-register": "warning",
  vendors: VendorsIcon,
  "applicability-statements": ApplicabilityIcon,
  policies: PoliciesIcon,
  "assigned-policies": "check",
  engagements: "checkDouble",
  findings: "search",
  members: MembersIcon,
  activity: "clock",
  frameworks: FrameworksIcon,
  "setup-check": SetupCheckIcon,
  connectors: ConnectorsIcon,
  notifications: NotificationsIcon,
  tests: TestsIcon,
  "connector-coverage": ConnectorCoverageIcon,
};

export const publicViewKeys: readonly ViewKey[] = ["overview", "evidence"];

export const roleViewKeys: Record<WorkspaceAccess["role"], readonly ViewKey[]> = {
  operator: [
    "my-work",
    "overview",
    "evidence",
    "google-workspace",
    "google-cloud",
    "slack",
    "email-domains",
    "azure",
    "aws",
    "entra",
    "okta",
    "engagements",
    "findings",
    "controls",
    "program-scope",
    "risk-register",
    "vendors",
    "applicability-statements",
    "policies",
    "members",
    "activity",
    "frameworks",
    "notifications",
    "setup-check",
    "connectors",
    "connector-coverage",
    "tests",
  ],
  reviewer: ["my-work", "overview", "evidence", "engagements", "vendors", "tests"],
  tester: ["my-work", "findings"],
  participant: ["my-work", "assigned-policies"],
};

export const workflowNavGroups: readonly {
  id: "work" | "monitoring" | "controls" | "audits";
  title: string;
  items: readonly View[];
}[] = [
  {
    id: "work",
    title: "Your work",
    items: ["my-work"],
  },
  {
    id: "monitoring",
    title: "Monitoring & evidence",
    items: ["overview", "evidence", "github", "google-workspace", "google-cloud", "slack", "email-domains", "azure", "aws", "entra", "okta", "connectors", "connector-coverage", "tests"],
  },
  {
    id: "controls",
    title: "Controls & governance",
    items: [
      "controls",
      "program-scope",
      "risk-register",
      "vendors",
      "applicability-statements",
      "policies",
      "assigned-policies",
      "frameworks",
    ],
  },
  {
    id: "audits",
    title: "Audits & review",
    items: ["engagements", "findings", "members", "activity", "notifications", "setup-check"],
  },
];

export type ResolvedNavItem = {
  key: View;
  label: string;
  href: string;
  icon: NavIcon;
  isSelected: boolean;
};

export function resolveWorkflowNavGroups(access: WorkspaceAccess, currentView: View) {
  const allowedViews = new Set<ViewKey>(
    roleViewKeys[access.role].filter((key) => !isRoleRestricted(access, key)),
  );

  return workflowNavGroups
    .map((group) => {
      const items: ResolvedNavItem[] = [];
      for (const itemKey of group.items) {
        if (itemKey === "github") {
          if (access.role === "operator" && !isRoleRestricted(access, "github")) {
            items.push({
              key: "github",
              label: "GitHub connection",
              href: workspaceHref("github"),
              icon: viewIcons.github,
              isSelected: currentView === "github",
            });
          }
          continue;
        }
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
