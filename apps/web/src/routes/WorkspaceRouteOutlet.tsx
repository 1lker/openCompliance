import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { Outlet, useRouter, useRouterState, type ErrorComponentProps } from "@tanstack/react-router";
import type { WorkspaceAccess } from "../api";
import AuditsShell, { isAuditsView } from "../audits/AuditsShell";
import { ConnectorRefusedBanner } from "../connector-return/ConnectorRefusedBanner";
import type { ConnectorReturn } from "../connector-return/connectorReturn";
import ConnectorsShell, { isConnectorAreaView } from "../connectors/ConnectorsShell";
import PrivacyShell, { isPrivacyView } from "../privacy/PrivacyShell";
import { isSettingsView, visibleSettingsSections } from "../settings/sections";
import SettingsShell from "../settings/SettingsShell";
import { useIsCompact } from "../ui/breakpoints";
import { Page, PageFailure, useIsInsidePage } from "../ui/layout";
import { useReportInnerSidebar } from "../ui/layout/RailInnerSidebarContext";
import { pageTypeForView, WorkspacePending } from "../WorkspaceFeedback";
import { viewLabel, views } from "../workspace-nav";
import { meets } from "../workspace-session/capabilities";
import { roleStartView } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import { GuardedReloadButton } from "./GuardedReloadButton";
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
  const { access } = useWorkspaceRoute();
  const isCompact = useIsCompact();
  const matchedView = useRouterState({
    select: (state) => viewForPath(state.matches[state.matches.length - 1]?.routeId ?? ""),
  });
  // Hold the inner-sidebar reservation across `/settings` cold-load redirects and lazy Settings
  // route resolution so the outer rail starts collapsed on frame 1 instead of animating closed
  // over the newly mounted Settings section.
  useReportInnerSidebar(
    !isCompact
    && Boolean(access && visibleSettingsSections(access).length > 1)
    && (view === "settings" || (matchedView !== view && isSettingsView(view))),
  );
  if (matchedView !== view) return <WorkspacePending view={view} />;
  const outlet = <Outlet />;
  if (isSettingsView(view)) {
    return <SettingsShell view={view}>{outlet}</SettingsShell>;
  }
  if (isConnectorAreaView(view)) {
    return <ConnectorsShell view={view}>{outlet}</ConnectorsShell>;
  }
  if (isPrivacyView(view)) {
    return <PrivacyShell view={view}>{outlet}</PrivacyShell>;
  }
  if (isAuditsView(view)) {
    return <AuditsShell view={view}>{outlet}</AuditsShell>;
  }
  return outlet;
}
