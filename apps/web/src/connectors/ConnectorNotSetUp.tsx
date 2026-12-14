import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { setupGuideHref } from "../connector-coverage/display";
import { ContentStack, FoldedRows } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider } from "./transport";

/** The plain trigger over what a connector's credentials must be allowed to read (scopes, roles, policies). */
export const CONNECTOR_PERMISSIONS_LABEL = "Permissions it needs";

/**
 * The one state of a connection page whose connector the server is not set up for (DESIGN.md pattern 18,
 * 4.5): the plain `Not connected` status under the page title, what cannot run yet, and, for an operator,
 * the connector's own section of the setup guide, where its connect steps are. What the credentials must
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
  return (
    <>
      <NotSetUp
        capability={providerDisplay[provider].label}
        labelledBy={labelledBy}
        access={access}
        consequence={consequence}
        setupGuideHref={setupGuideHref(provider)}
      />
      {permissions && (
        <FoldedRows label={CONNECTOR_PERMISSIONS_LABEL}>
          <ContentStack>{permissions}</ContentStack>
        </FoldedRows>
      )}
    </>
  );
}
