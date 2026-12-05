import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Outlet, useRouter, useRouterState, type ErrorComponentProps } from "@tanstack/react-router";
import type { WorkspaceAccess } from "../api";
import { ConnectorRefusedBanner } from "../connector-return/ConnectorRefusedBanner";
import type { ConnectorReturn } from "../connector-return/connectorReturn";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { WorkspaceView } from "../workspace-session/types";
import { viewForPath } from "./paths";
import { useWorkspaceRoute } from "./workspaceRouteContext";

/** Thrown by a route's `beforeLoad` when the signed-in role may not open the view. */
export class ViewRestrictedError extends Error {
  constructor(readonly view: WorkspaceView) {
    super(`View ${view} is not available for the current workspace role`);
    this.name = "ViewRestrictedError";
  }
}

/**
 * The shared denied state for a view the current role may not open. A member sent back from a connector
 * they cannot connect reads which one, and who to ask.
 */
export function ViewUnavailable({ access, refused }: { access: WorkspaceAccess; refused?: ConnectorReturn }) {
  const tester = access.role === "tester";
  const ownWork = lacksViewCapability(access, "overview");
  const back = (
    <Link href={tester ? views.findings.href : ownWork ? views["my-work"].href : views.overview.href} hasUnderline>
      {tester ? "Go to external findings" : ownWork ? "Go to my work" : "Back to overview"}
    </Link>
  );
  if (refused) return <ConnectorRefusedBanner returned={refused} back={back} />;
  return (
    <EmptyState
      title="View unavailable"
      description="This view is not available for your current workspace role."
      headingLevel={2}
      actions={back}
    />
  );
}

/** Route error state: the denied state for a restricted view, otherwise a retryable failure. */
export function WorkspaceRouteError({ error }: ErrorComponentProps) {
  const router = useRouter();
  const { access } = useWorkspaceRoute();
  if (error instanceof ViewRestrictedError && access) return <ViewUnavailable access={access} />;
  return (
    <Banner
      status="error"
      role="alert"
      title={<Heading level={2}>Could not load this view</Heading>}
      description="The page could not be loaded. Try again."
      endContent={<Button label="Retry" onClick={() => void router.invalidate()} />}
    />
  );
}

/**
 * Renders the routed screen only once the router has matched the same view the
 * session verified; until then the view's companion skeleton holds its place.
 */
export function WorkspaceRouteOutlet({ view }: { view: WorkspaceView }) {
  const matchedView = useRouterState({
    select: (state) => viewForPath(state.matches[state.matches.length - 1]?.routeId ?? ""),
  });
  return matchedView === view ? <Outlet /> : <WorkspacePending view={view} />;
}
