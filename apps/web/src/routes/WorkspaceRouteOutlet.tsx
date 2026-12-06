import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Outlet, useRouter, useRouterState, type ErrorComponentProps } from "@tanstack/react-router";
import type { WorkspaceAccess } from "../api";
import { ConnectorRefusedBanner } from "../connector-return/ConnectorRefusedBanner";
import type { ConnectorReturn } from "../connector-return/connectorReturn";
import { WorkspacePending } from "../WorkspaceFeedback";
import { viewLabel, views } from "../workspace-nav";
import { roleStartView } from "../workspace-session/selectors";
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

/** Thrown when a screen's code could not load, for example while the connection was down. */
export class ScreenLoadError extends Error {
  constructor(readonly view: WorkspaceView, cause: unknown) {
    super(`The ${view} view could not be loaded`, { cause });
    this.name = "ScreenLoadError";
  }
}

/**
 * The shared denied state for a view the current role may not open: it names the role's start screen as that screen's
 * title reads and links to it, except on the start screen itself, where the link would lead to the page already
 * open. A member who is not an operator is told who can change their role. The sentence is running text, so its
 * link keeps the line instead of growing to a touch target. A member sent back from a connector they cannot connect
 * reads which one, and who to ask.
 */
export function ViewUnavailable({ access, view, refused }: {
  access: WorkspaceAccess;
  view: WorkspaceView;
  refused?: ConnectorReturn;
}) {
  const start = roleStartView(access);
  const back = view === start ? null : <Link href={views[start].href} hasUnderline>Go to {viewLabel(start, access)}</Link>;
  if (refused) return <ConnectorRefusedBanner returned={refused} back={back} />;
  return (
    <Banner
      status="warning"
      role="alert"
      title={<Heading level={2}>View unavailable</Heading>}
      description={(
        <span>
          Your role in this workspace does not include this view.
          {access.role !== "operator" && " An operator of this workspace can change your role."}
          {back && <>{" "}{back}</>}
        </span>
      )}
    />
  );
}

/**
 * Route error state: the denied state for a restricted view, otherwise a retryable failure. A screen whose code
 * failed to load is loaded again with the page at the same address: the browser keeps a failed module import for
 * the life of the page, so importing it again in place answers with the same failure and never asks the server.
 */
export function WorkspaceRouteError({ error }: ErrorComponentProps) {
  const router = useRouter();
  const { access } = useWorkspaceRoute();
  if (error instanceof ViewRestrictedError && access) return <ViewUnavailable access={access} view={error.view} />;
  const retry = error instanceof ScreenLoadError ? () => window.location.reload() : () => void router.invalidate();
  return (
    <Banner
      status="error"
      role="alert"
      title={<Heading level={2}>Could not load this view</Heading>}
      description="The page could not be loaded. Try again."
      endContent={<Button label="Retry" onClick={retry} />}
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
