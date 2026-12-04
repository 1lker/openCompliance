import type { IconName } from "@astryxdesign/core/Icon";
import type { ComponentType, SVGProps } from "react";
import type { WorkspaceAccess } from "./api";
import { ApplicabilityIcon, ConnectorsIcon, EmailDomainsIcon, FrameworksIcon, GoogleWorkspaceIcon, MembersIcon, NotificationsIcon, PoliciesIcon, SetupCheckIcon, TestsIcon, VendorsIcon } from "./nav-icons";
import { isRoleRestricted } from "./workspace-session/selectors";

export const roleLabels: Record<WorkspaceAccess["role"], string> = {
  operator: "Operator",
  reviewer: "Reviewer",
  tester: "Tester",
  participant: "Participant",
};

export const views = {
  "my-work": { label: "My work", href: "/?view=my-work" },
  overview: { label: "Overview", href: "/" },
  evidence: { label: "Evidence", href: "/?view=evidence" },
  "google-workspace": { label: "Google Workspace", href: "/?view=google-workspace" },
  "email-domains": { label: "Email domains", href: "/?view=email-domains" },
  engagements: { label: "Audit engagements", href: "/?view=engagements" },
  findings: { label: "External findings", href: "/?view=findings" },
  controls: { label: "Controls", href: "/?view=controls" },
  "program-scope": { label: "Program scope", href: "/?view=program-scope" },
  "risk-register": { label: "Risk register", href: "/?view=risk-register" },
  vendors: { label: "Vendors", href: "/?view=vendors" },
  "applicability-statements": { label: "Applicability", href: "/?view=applicability-statements" },
  policies: { label: "Policies", href: "/?view=policies" },
  "assigned-policies": { label: "Assigned policies", href: "/?view=assigned-policies" },
  members: { label: "Members", href: "/?view=members" },
  activity: { label: "Activity", href: "/?view=activity" },
  roadmap: { label: "Roadmap", href: "/?view=roadmap" },
  frameworks: { label: "Frameworks", href: "/?view=frameworks" },
  "setup-check": { label: "Setup check", href: "/?view=setup-check" },
  connectors: { label: "Connectors", href: "/?view=connectors" },
  notifications: { label: "Notifications", href: "/?view=notifications" },
  tests: { label: "Tests", href: "/?view=tests" },
} as const;

export type ViewKey = keyof typeof views;
export type View = ViewKey | "github";

export type NavIcon = IconName | ComponentType<SVGProps<SVGSVGElement>>;

export const viewIcons: Record<View, NavIcon> = {
  "my-work": "success",
  overview: "viewColumns",
  evidence: "copy",
  github: "wrench",
  "google-workspace": GoogleWorkspaceIcon,
  "email-domains": EmailDomainsIcon,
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
  roadmap: "calendar",
  frameworks: FrameworksIcon,
  "setup-check": SetupCheckIcon,
  connectors: ConnectorsIcon,
  notifications: NotificationsIcon,
  tests: TestsIcon,
};

export const publicViewKeys: readonly ViewKey[] = ["overview", "evidence", "roadmap"];

export const roleViewKeys: Record<WorkspaceAccess["role"], readonly ViewKey[]> = {
  operator: [
    "my-work",
    "overview",
    "evidence",
    "google-workspace",
    "email-domains",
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
    "roadmap",
    "frameworks",
    "notifications",
    "setup-check",
    "connectors",
    "tests",
  ],
  reviewer: ["my-work", "overview", "evidence", "engagements", "vendors", "roadmap", "tests"],
  tester: ["my-work", "findings", "roadmap"],
  participant: [],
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
    items: ["overview", "evidence", "github", "google-workspace", "email-domains", "connectors", "tests"],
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
    items: ["engagements", "findings", "members", "activity", "roadmap", "notifications", "setup-check"],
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
          if (access.role === "operator") {
            items.push({
              key: "github",
              label: "GitHub connection",
              href: "/?view=github",
              icon: viewIcons.github,
              isSelected: currentView === "github",
            });
          }
          continue;
        }
        if (!allowedViews.has(itemKey)) continue;
        items.push({
          key: itemKey,
          label: views[itemKey].label,
          href: views[itemKey].href,
          icon: viewIcons[itemKey],
          isSelected: currentView === itemKey,
        });
      }
      return { id: group.id, title: group.title, items };
    })
    .filter((group) => group.items.length > 0);
}
