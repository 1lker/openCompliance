import type { IconName } from "@astryxdesign/core/Icon";
import type { WorkspaceAccess } from "./api";
import { workspaceHref } from "./routes/paths";
import { isRoleRestricted } from "./workspace-session/selectors";

export const views = {
  overview: { label: "Overview", href: "/" },
  evidence: { label: "Evidence", href: workspaceHref("evidence") },
  engagements: { label: "Audit engagements", href: workspaceHref("engagements") },
  findings: { label: "External findings", href: workspaceHref("findings") },
  controls: { label: "Controls", href: workspaceHref("controls") },
  "program-scope": { label: "Program scope", href: workspaceHref("program-scope") },
  "risk-register": { label: "Risk register", href: workspaceHref("risk-register") },
  "applicability-statements": { label: "Applicability", href: workspaceHref("applicability-statements") },
  policies: { label: "Policies", href: workspaceHref("policies") },
  "assigned-policies": { label: "Assigned policies", href: workspaceHref("assigned-policies") },
  members: { label: "Members", href: workspaceHref("members") },
  activity: { label: "Activity", href: workspaceHref("activity") },
  roadmap: { label: "Roadmap", href: workspaceHref("roadmap") },
} as const;

export type ViewKey = keyof typeof views;
export type View = ViewKey | "github";

export const viewIcons: Record<View, IconName> = {
  overview: "viewColumns",
  evidence: "copy",
  github: "wrench",
  controls: "check",
  "program-scope": "funnel",
  "risk-register": "warning",
  "applicability-statements": "viewColumns",
  policies: "copy",
  "assigned-policies": "check",
  engagements: "checkDouble",
  findings: "search",
  members: "viewColumns",
  activity: "clock",
  roadmap: "calendar",
};

export const publicViewKeys: readonly ViewKey[] = ["overview", "evidence", "roadmap"];

export const roleViewKeys: Record<WorkspaceAccess["role"], readonly ViewKey[]> = {
  operator: [
    "overview",
    "evidence",
    "engagements",
    "findings",
    "controls",
    "program-scope",
    "risk-register",
    "applicability-statements",
    "policies",
    "members",
    "activity",
    "roadmap",
  ],
  reviewer: ["overview", "evidence", "engagements", "roadmap"],
  tester: ["findings", "roadmap"],
  participant: [],
};

export const workflowNavGroups: readonly {
  id: "monitoring" | "controls" | "audits";
  title: string;
  items: readonly View[];
}[] = [
  {
    id: "monitoring",
    title: "Monitoring & evidence",
    items: ["overview", "evidence", "github"],
  },
  {
    id: "controls",
    title: "Controls & governance",
    items: [
      "controls",
      "program-scope",
      "risk-register",
      "applicability-statements",
      "policies",
      "assigned-policies",
    ],
  },
  {
    id: "audits",
    title: "Audits & review",
    items: ["engagements", "findings", "members", "activity", "roadmap"],
  },
];

export type ResolvedNavItem = {
  key: View;
  label: string;
  href: string;
  icon: IconName;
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
