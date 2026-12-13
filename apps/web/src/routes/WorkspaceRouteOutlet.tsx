import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { Outlet, useRouter, useRouterState, type ErrorComponentProps } from "@tanstack/react-router";
import type { WorkspaceAccess } from "../api";
import AuditsShell from "../audits/AuditsShell";
import { ConnectorRefusedBanner } from "../connector-return/ConnectorRefusedBanner";
import type { ConnectorReturn } from "../connector-return/connectorReturn";
import ConnectorsShell from "../connectors/ConnectorsShell";
import PrivacyShell, { isPrivacyView } from "../privacy/PrivacyShell";
import { isSettingsView, settingsSectionForView } from "../settings/sections";
import { SettingsPageHost } from "../settings/SettingsShell";
import { Page, PageFailure, useIsInsidePage } from "../ui/layout";
import { useReportInnerSidebar } from "../ui/layout/RailInnerSidebarContext";
import { pageTypeForView, WorkspacePending } from "../WorkspaceFeedback";
import { viewLabel, views } from "../workspace-nav";
import { meets } from "../workspace-session/capabilities";
import { roleStartView } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import { GuardedReloadButton } from "./GuardedReloadButton";
import { matchInnerSidebarShell } from "./innerSidebarRoutes";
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

export function ViewUnavailable({ access, view, refused }: {
  access: WorkspaceAccess;
  view: WorkspaceView;
  refused?: ConnectorReturn;
}) {
  useReportInnerSidebar(false);
  const insidePage = useIsInsidePage();
  const start = roleStartView(access);
  const back = view === start ? null : <Link href={views[start].href} hasUnderline>Go to {viewLabel(start, access)}</Link>;
  const content = refused ? (
    <ConnectorRefusedBanner returned={refused} back={back} />
  ) : (
    <PageFailure
      kind="denied"
      headingLevel={2}
      title="View unavailable"
      description={(
        <Text>
          Your role in this workspace does not include this view.
          {!meets(access, "workspace_administration:workspace") && " An administrator of this workspace can change your role."}
          {back && <>{" "}{back}</>}
        </Text>
      )}
    />
  );
  return insidePage ? content : <Page type={pageTypeForView(view)}>{content}</Page>;
}

export function WorkspaceRouteError({ error }: ErrorComponentProps) {
  useReportInnerSidebar(false);
  const insidePage = useIsInsidePage();
  const router = useRouter();
  const { access } = useWorkspaceRoute();
  if (error instanceof ViewRestrictedError && access) return <ViewUnavailable access={access} view={error.view} />;
  const retryProps = error instanceof ScreenLoadError
    ? { action: <GuardedReloadButton /> }
    : { onRetry: () => void router.invalidate() };
  const content = (
    <PageFailure
      kind="load"
      headingLevel={2}
      title="Could not load this view"
      description="The page could not be loaded. Try again."
      {...retryProps}
    />
  );
  return insidePage ? content : <Page type={error instanceof ScreenLoadError ? pageTypeForView(error.view) : "register"}>{content}</Page>;
}

export function WorkspaceRouteOutlet({ view }: { view: WorkspaceView }) {
  const matchedView = useRouterState({
    select: (state) => viewForPath(state.matches[state.matches.length - 1]?.routeId ?? ""),
  });
  if (matchedView !== view) return <WorkspacePending view={view} />;
  const outlet = <Outlet />;
  const innerShell = matchInnerSidebarShell(view);
  if (innerShell) {
    switch (innerShell.area) {
      case "connectors":
        return <ConnectorsShell view={innerShell.view}>{outlet}</ConnectorsShell>;
      case "audits":
        return <AuditsShell view={innerShell.view}>{outlet}</AuditsShell>;
    }
  }
  if (isPrivacyView(view)) {
    return <PrivacyShell view={view}>{outlet}</PrivacyShell>;
  }
  if (isSettingsView(view) && settingsSectionForView(view).opensAsPage) {
    return <SettingsPageHost view={view}>{outlet}</SettingsPageHost>;
  }
  return outlet;
}
