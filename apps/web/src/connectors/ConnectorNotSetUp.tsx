import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { setupGuideHref } from "../connector-coverage/display";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ContentStack, FoldedRows } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { isRoleRestricted } from "../workspace-session/selectors";
import { ConnectorConnect } from "./ConnectorConnect";
import { ConnectorTurnOnSteps } from "./ConnectorTurnOnSteps";
import { ExampleConnectorSummary } from "./ExampleConnectorSummary";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider } from "./transport";

/** The plain trigger over what a connector's credentials must be allowed to read (scopes, roles, policies). */
export const CONNECTOR_PERMISSIONS_LABEL = "Permissions it needs";

/** How a connector is connected: from this page, or on the server, which the folded steps describe. */
const SERVER_ADVICE =
  "An administrator connects it here. Its keys are encrypted on the server and never shown again.";

/** The trigger over the steps that set a connector up on the server instead of here. */
export const SERVER_STEPS_LABEL = "Set it up on the server instead";

/** Why the example workspace offers no steps: its server signs in with the example roster, which no connector accepts. */
const EXAMPLE_ADVICE =
  "The example workspace cannot connect a real account. Connect it in your own workspace.";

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
  exampleInHeader,
}: {
  provider: ConnectorProvider;
  /** The page heading's id, which names the connector. */
  labelledBy?: string;
  access: WorkspaceAccess | undefined;
  /** One sentence on what cannot run until the connector is connected. */
  consequence: string;
  /** The connector's scope, role or policy sections, shown folded. */
  permissions?: ReactNode;
  /** The page spreads `useExampleConnectorHeader` into its header, which then holds the example's health and notice. */
  exampleInHeader?: boolean;
}) {
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  // The example workspace's server answers every connector as connected to a synthetic account: show that
  // connection and its tests, not the steps that turn the connector on.
  if (isExampleWorkspace && access) return <ExampleConnectorSummary provider={provider} access={access} inHeader={exampleInHeader} />;
  const isOperator = access !== undefined && access.workspaceId !== "demo" && !isRoleRestricted(access, "setup-check");
  return (
    <>
      <NotSetUp
        capability={providerDisplay[provider].label}
        labelledBy={labelledBy}
        access={access}
        consequence={consequence}
        setupGuideHref={setupGuideHref(provider)}
        guideAdvice={isExampleWorkspace ? EXAMPLE_ADVICE : SERVER_ADVICE}
      />
      {isOperator && settled && !isExampleWorkspace && (
        <>
          <ConnectorConnect provider={provider} access={access} />
          <FoldedRows label={SERVER_STEPS_LABEL}>
            <ConnectorTurnOnSteps provider={provider} access={access} />
          </FoldedRows>
        </>
      )}
      {permissions && (
        <FoldedRows label={CONNECTOR_PERMISSIONS_LABEL}>
          <ContentStack>{permissions}</ContentStack>
        </FoldedRows>
      )}
    </>
  );
}
