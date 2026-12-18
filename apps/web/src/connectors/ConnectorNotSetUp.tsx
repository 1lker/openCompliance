import { useTranslation } from "react-i18next";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { setupGuide } from "../connector-coverage/display";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ContentStack, FoldedRows } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { isRoleRestricted } from "../workspace-session/selectors";
import { ConnectorConnect } from "./ConnectorConnect";
import { ConnectorSetupSteps } from "./ConnectorSetupSteps";
import { ConnectorTurnOnSteps } from "./ConnectorTurnOnSteps";
import { ExampleConnectorSummary } from "./ExampleConnectorSummary";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider } from "./transport";

/**
 * The one state of a connection page whose connector the server is not set up for (DESIGN.md pattern 18,
 * 4.5): the plain `Not connected` status under the page title, what cannot run yet, and, for an operator,
 * the Connect action, with the steps that set it up on the server folded under it (none in the example
 * workspace, whose server signs in with the example roster, which no connector accepts). What the credentials must
 * be allowed to read (scopes, roles, policies) stays on the page, folded behind one plain trigger, because
 * the server administrator needs it only while following the guide.
 */
export function ConnectorNotSetUp({
  provider,
  labelledBy,
  access,
  consequence,
  permissions,
}: {
  provider: ConnectorProvider;
    labelledBy?: string;
  access: WorkspaceAccess | undefined;
    consequence: string;
    permissions?: ReactNode;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  // The example workspace's server answers every connector as connected to a synthetic account: show that
  // connection and its tests, not the steps that turn the connector on.
  if (isExampleWorkspace && access) return <ExampleConnectorSummary provider={provider} access={access} />;
  const isOperator = access !== undefined && access.workspaceId !== "demo" && !isRoleRestricted(access, "setup-check");
  return (
    <>
      <NotSetUp
        capability={providerDisplay[provider].label}
        labelledBy={labelledBy}
        access={access}
        consequence={consequence}
        setupGuide={setupGuide(provider)}
        guideAdvice={isExampleWorkspace ? t("connectors.theExampleWorkspaceCannotConnectAReal") : t("connectors.adminConnect")}
      />
      {isOperator && settled && !isExampleWorkspace && (
        <>
          <ConnectorSetupSteps provider={provider} />
          <ConnectorConnect provider={provider} access={access} />
          <FoldedRows label={t("connectors.setItUpOnTheServerInstead")}>
            <ConnectorTurnOnSteps provider={provider} access={access} />
          </FoldedRows>
        </>
      )}
      {permissions && (
        <FoldedRows label={t("connectors.permissionsItNeeds")}>
          <ContentStack>{permissions}</ContentStack>
        </FoldedRows>
      )}
    </>
  );
}
