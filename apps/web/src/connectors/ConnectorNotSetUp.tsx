import { useTranslation } from "react-i18next";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { setupGuide } from "../connector-coverage/display";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ContentStack, FoldedRows } from "../ui/layout";
import { PendingBox, SetupSkeletonBody } from "../ui/states/PageSkeleton";
import { NotSetUp } from "../ui/NotSetUp";
import { isRoleRestricted } from "../workspace-session/selectors";
import { ConnectorConnect } from "./ConnectorConnect";
import { ConnectorSetupSteps } from "./ConnectorSetupSteps";
import { ConnectorTurnOnSteps } from "./ConnectorTurnOnSteps";
import { ExampleConnectorSummary } from "./ExampleConnectorSummary";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider } from "./transport";

/** Operators get the setup steps directly. Other viewers still need to know who can connect the account. */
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
  if (!settled) return (
    <PendingBox label={t("setupSteps.title")}>
      <SetupSkeletonBody />
    </PendingBox>
  );
  if (isExampleWorkspace && access) return <ExampleConnectorSummary provider={provider} access={access} />;
  const isOperator = access !== undefined && access.workspaceId !== "demo" && !isRoleRestricted(access, "setup-check");
  return (
    <>
      {isOperator ? (
        <ContentStack role="group" aria-label={providerDisplay[provider].label}>
          <ConnectorSetupSteps provider={provider} consequence={consequence} />
          <ConnectorConnect provider={provider} access={access} />
          <FoldedRows label={t("connectors.setItUpOnTheServerInstead")}>
            <ConnectorTurnOnSteps provider={provider} access={access} />
          </FoldedRows>
        </ContentStack>
      ) : (
        <NotSetUp
          capability={providerDisplay[provider].label}
          labelledBy={labelledBy}
          access={access}
          consequence={consequence}
          setupGuide={setupGuide(provider)}
          guideAdvice={t("connectors.adminConnect")}
        />
      )}
      {permissions && (
        <FoldedRows label={t("connectors.permissionsItNeeds")}>
          <ContentStack>{permissions}</ContentStack>
        </FoldedRows>
      )}
    </>
  );
}
