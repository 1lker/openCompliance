import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import { formatNumber } from "../i18n";
import { MachineText } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { ResultRegion, tokenFailures, type ResultRow } from "./accounts";
import { listText } from "./parts";

type Connection = components["schemas"]["TerraformConnection"];
type Run = NonNullable<Connection["latestRun"]>;
type Workspace = components["schemas"]["TerraformWorkspaceResult"];
type Administrator = components["schemas"]["TerraformAdministrator"];

const APPROVAL_RULE = "terraform.apply-approval";
const TWO_FACTOR_RULE = "terraform.two-factor-required";
const ADMIN_RULE = "terraform.admin-count";
const TOKEN_FILE = "OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE";

const WORKSPACE_ORDER: Record<Workspace["standing"], number> = {
  applies_automatically: 0, runs_locally: 1, not_reported: 2, needs_approval: 3,
};

const ADMINISTRATOR_ORDER = { owner: 0, administrator: 1, service_account: 2 } as const;

function workspaceRow(workspace: Workspace): ResultRow {
  return {
    id: workspace.workspaceId,
    name: workspace.name,
    identifier: null,
    detail: workspace.project,
    inScope: true,
    order: WORKSPACE_ORDER[workspace.standing],
    standing: <LifecycleText kind="terraform_workspace" state={workspace.standing} />,
  };
}

function administratorRow(administrator: Administrator): ResultRow {
  const state = administrator.serviceAccount ? "service_account" : administrator.owner ? "owner" : "administrator";
  return {
    id: administrator.userId,
    name: administrator.name ?? translate("connections.accountId", { id: administrator.userId }),
    identifier: null,
    detail: listText(administrator.teams),
    inScope: true,
    order: ADMINISTRATOR_ORDER[state],
    standing: translate(`connections.terraformRole.${state}`),
  };
}

function assessmentOf(run: Run | null, ruleId: string) {
  return run?.results.find(({ assessment }) => assessment.ruleId === ruleId) ?? null;
}

function Details({ connection, run, settingsNamedFor }: { connection: Connection; run: Run | null; settingsNamedFor: ReadonlySet<string> }) {
  const { t } = useTranslation("workspace-admin");
  const approval = assessmentOf(run, APPROVAL_RULE)?.assessment ?? null;
  const admins = assessmentOf(run, ADMIN_RULE)?.assessment ?? null;
  const workspaces = approval?.workspaces ?? [];
  const unmatchedNames = approval?.unmatchedNames ?? [];
  const administrators = admins?.administrators ?? [];
  const having = (standing: Workspace["standing"]) => workspaces.filter((item) => item.standing === standing).length;
  const people = administrators.filter((item) => !item.serviceAccount).length;
  const { productionWorkspaces, productionProjects, maxAdmins } = connection.parameters;
  return (
    <>
      <ResultRegion
        provider="terraform"
        title={t("connections.terraformWorkspaces")}
        ruleId={APPROVAL_RULE}
        disconnected={connection.disconnected}
        parameters={[
          ...(productionWorkspaces.length > 0 || productionProjects.length === 0
            ? [{ label: t("connections.terraformNamed"), value: productionWorkspaces.length > 0 ? listText(productionWorkspaces) : t("connections.notSet"), isUnset: productionWorkspaces.length === 0 }]
            : []),
          ...(productionProjects.length > 0 ? [{ label: t("connections.terraformProjects"), value: listText(productionProjects) }] : []),
          ...(unmatchedNames.length > 0 ? [{ label: t("connections.terraformUnmatched"), value: listText(unmatchedNames) }] : []),
        ]}
        unsetNamed={(approval?.missingParameters.length ?? 0) > 0}
        resultNamed={settingsNamedFor.has(APPROVAL_RULE)}
        assessment={approval}
        rows={workspaces.map(workspaceRow)}
        figuresLabel={t("connections.terraformApprovalLatest")}
        figures={workspaces.length > 0 ? [
          { label: t("lifecycle.terraform_workspace.needs_approval"), value: having("needs_approval"), of: workspaces.length, unit: t("connections.terraformWorkspaceUnit"), bar: true, always: true },
          { label: t("lifecycle.terraform_workspace.applies_automatically"), value: having("applies_automatically") },
          { label: t("lifecycle.terraform_workspace.runs_locally"), value: having("runs_locally") },
          { label: t("lifecycle.terraform_workspace.not_reported"), value: having("not_reported") },
        ] : []}
        nameHeader={t("connections.terraformWorkspace")}
        detailHeader={t("connections.terraformProject")}
        unreadText={t("connections.terraformWorkspacesFailed")}
        emptyText={t("connections.terraformNoWorkspaces")}
      />
      <ResultRegion
        provider="terraform"
        title={t("connections.terraformAdmins")}
        ruleId={ADMIN_RULE}
        disconnected={connection.disconnected}
        parameters={[{ label: t("connections.terraformMaxAdmins"), value: maxAdmins === null ? t("connections.notSet") : formatNumber(maxAdmins), isUnset: maxAdmins === null }]}
        unsetNamed={(admins?.missingParameters.length ?? 0) > 0}
        assessment={admins}
        rows={administrators.map(administratorRow)}
        figuresLabel={t("connections.terraformAdminsLatest")}
        figures={administrators.length > 0 ? [
          { label: t("connections.terraformPeople"), value: people, always: true },
          { label: t("connections.terraformTokenAccounts"), value: administrators.length - people },
        ] : []}
        nameHeader={t("connections.account")}
        detailHeader={t("connections.terraformTeams")}
        standingHeader={t("connections.role")}
        unreadText={t("connections.terraformAdminsFailed")}
        emptyText={t("connections.terraformNoAdmins")}
      />
    </>
  );
}

/** Whether the organization has the setting on, as the latest run read it. */
function setting(value: boolean | null): string {
  if (value === null) return translate("connections.unavailable");
  return value ? translate("connections.dopplerOn") : translate("connections.off");
}

export const terraformScreen: ConnectorScreenDefinition<Connection> = {
  provider: "terraform",
  view: "terraform",
  path: "/api/connectors/terraform",
  tests: [
    { ruleId: APPROVAL_RULE, titleKey: "connections.terraformApprovalRule" },
    { ruleId: TWO_FACTOR_RULE, titleKey: "connections.terraformTwoFactorRule" },
    { ruleId: ADMIN_RULE, titleKey: "connections.terraformAdminRule" },
  ],
  targetId: (connection) => connection.target,
  exactTarget: true,
  accountFacts: (connection) => [
    { label: translate("connections.organization"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
    ...(connection.organization ? [
      { label: translate("connections.terraformSso"), value: setting(connection.organization.ssoEnabled) },
      { label: translate("connections.terraformVisible"), value: connection.organization.visibleWorkspaces === null ? translate("connections.unavailable") : formatNumber(connection.organization.visibleWorkspaces) },
    ] : []),
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.terraformSetup"); },
    get connectedDescription() { return translate("connections.terraformSetup"); },
    get refusedAdvice() { return translate("connections.terraformRefused"); },
  },
  get consequence() { return translate("connections.terraformRequired"); },
  runResult: (run, ruleId) => {
    const result = assessmentOf(run, ruleId);
    if (!result) return null;
    const { assessment, checkId } = result;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId,
      // The counts already stand in the regions below; say them once.
      summary: null,
    };
  },
  failures: tokenFailures(() => providerDisplay.terraform.label),
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get production_workspaces() { return translate("connections.terraformWorkspaces"); },
    get production_projects() { return translate("connections.terraformProjects"); },
    get max_admins() { return translate("connections.terraformMaxAdmins"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
