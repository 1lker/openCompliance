import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { setupGuideHref } from "../connector-coverage/display";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { ContentStack, FoldedRows } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { isRoleRestricted } from "../workspace-session/selectors";
import { ConnectorTurnOnSteps } from "./ConnectorTurnOnSteps";
import { ExampleConnectorSummary } from "./ExampleConnectorSummary";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider } from "./transport";

/** The plain trigger over what a connector's credentials must be allowed to read (scopes, roles, policies). */
export const CONNECTOR_PERMISSIONS_LABEL = "Permissions it needs";

/** Where a connector is turned on, and why there: the steps follow under the state. */
const SERVER_ADVICE =
  "Your server administrator turns it on on the server, not on this page, so its credentials never pass through the browser.";

/** Why the example workspace offers no steps: its server signs in with the example roster, which no connector accepts. */
const EXAMPLE_ADVICE =
  "The example workspace cannot connect a real account. Turn it on in your own workspace, on a server that uses single sign-on.";

/**
 * The one state of a connection page whose connector the server is not set up for (DESIGN.md pattern 18,
 * 4.5): the plain `Not connected` status under the page title, what cannot run yet, and, for an operator,
 * the connector's own section of the setup guide and the steps that turn it on on the server (none in the example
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
  /** The page heading's id, which names the connector. */
  labelledBy?: string;
  access: WorkspaceAccess | undefined;
  /** One sentence on what cannot run until the connector is connected. */
  consequence: string;
  /** The connector's scope, role or policy sections, shown folded. */
  permissions?: ReactNode;
}) {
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
        setupGuideHref={setupGuideHref(provider)}
        guideAdvice={isExampleWorkspace ? EXAMPLE_ADVICE : SERVER_ADVICE}
      />
      {isOperator && settled && !isExampleWorkspace && <ConnectorTurnOnSteps provider={provider} access={access} />}
      {permissions && (
        <FoldedRows label={CONNECTOR_PERMISSIONS_LABEL}>
          <ContentStack>{permissions}</ContentStack>
        </FoldedRows>
      )}
    </>
  );
}
