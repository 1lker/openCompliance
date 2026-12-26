import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { canCreateChange } from "../change-records/changeActions";
import { hasPrivacyAccess } from "../data-subject-requests/api";
import { workspaceHref } from "../routes/paths";
import { createFrom, followHref } from "../ui/commandActions";
import type { ShellCommand } from "../ui/CommandMenu";
import { isAreaOff, type ViewKey } from "../workspace-nav";
import {
  CREATE_CONTROL_REQUIRES,
  MANAGE_ACCESS_REVIEWS_REQUIRES,
  MANAGE_INCIDENTS_REQUIRES,
  meets,
  reachesSection,
  TEAM_QUEUE_REQUIRES,
} from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";

type CreateCommand = {
  /** The `data-command-id` of the register's own create button, which the command presses. */
  id: string;
  view: ViewKey;
  href?: string;
  /** The button's own label, by namespace and key, so the two never differ. */
  label: string;
  /** The check the register makes before it shows the button, beyond opening the register at all. */
  isAllowed: (access: WorkspaceAccess) => boolean;
  /** Listed before anything is typed. The rest are found by typing, so the menu still opens short. */
  isCommon?: boolean;
};

const isOperator = (access: WorkspaceAccess) => access.role === "operator";

const createCommands: readonly CreateCommand[] = [
  { id: "create-risk", view: "risk-register", label: "policies-risks-checks:risks.add", isAllowed: (access) => reachesSection(access, "manageRisks"), isCommon: true },
  { id: "create-vendor", view: "vendors", label: "vendors:addVendor", isAllowed: (access) => reachesSection(access, "manageVendors"), isCommon: true },
  { id: "create-policy", view: "policies", label: "policies-risks-checks:policies.newPolicy", isAllowed: (access) => reachesSection(access, "managePolicies"), isCommon: true },
  { id: "create-incident", view: "incidents", label: "incidents-actions-registers:recordIncident", isAllowed: (access) => meets(access, MANAGE_INCIDENTS_REQUIRES), isCommon: true },
  { id: "start-access-review", view: "access-reviews", label: "shell-home:shell.startAccessReview", isAllowed: (access) => meets(access, MANAGE_ACCESS_REVIEWS_REQUIRES), isCommon: true },
  { id: "create-control", view: "controls", label: "controls-frameworks:newControl", isAllowed: (access) => meets(access, CREATE_CONTROL_REQUIRES) },
  { id: "create-task", view: "my-work", label: "workspace-admin:myWork.task.new", isAllowed: (access) => meets(access, TEAM_QUEUE_REQUIRES) },
  { id: "create-change", view: "changes", label: "security-operations:changes.newChange", isAllowed: canCreateChange },
  { id: "create-vulnerability", view: "vulnerabilities", label: "security-operations:vulnerabilities.add", isAllowed: (access) => reachesSection(access, "manageVulnerabilities") },
  {
    id: "create-corrective-action", view: "internal-audits", href: workspaceHref("internal-audits", { section: "corrective-actions" }),
    label: "incidents-actions-registers:newCorrectiveAction", isAllowed: (access) => reachesSection(access, "manageGovernance"),
  },
  { id: "create-engagement", view: "engagements", label: "shell-home:states.newEngagement", isAllowed: isOperator },
  { id: "create-data-subject-request", view: "data-subject-requests", label: "privacy:dsr.log", isAllowed: hasPrivacyAccess },
  { id: "create-member", view: "members", label: "shell-home:states.addMember", isAllowed: isOperator },
];

/**
 * What the member may create, offered on every page, without the areas the workspace switched off. Each command opens
 * the register and presses its create button.
 */
export function useCreateCommands(
  access: WorkspaceAccess | undefined,
  hiddenAreas: readonly string[] | undefined,
): readonly ShellCommand[] {
  const { t } = useTranslation("shell-home");
  return useMemo(() => {
    if (!access || access.workspaceId === "demo") return [];
    return createCommands
      .filter(({ view, isAllowed }) => !isRoleRestricted(access, view) && isAllowed(access) && !isAreaOff(access, hiddenAreas, view))
      .map(({ id, view, href, label, isCommon }) => ({
        id,
        label: t(label),
        group: t("shell.create"),
        icon: "oc:add",
        keywords: [t("shell.createWords")],
        isTypedOnly: !isCommon,
        run: () => createFrom(id, () => followHref(href ?? workspaceHref(view))),
      }));
  }, [access, hiddenAreas, t]);
}
