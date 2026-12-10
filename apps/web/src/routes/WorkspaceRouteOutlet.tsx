import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { Outlet, useRouter, useRouterState, type ErrorComponentProps } from "@tanstack/react-router";
import type { WorkspaceAccess } from "../api";
import AuditsShell, { isAuditsView } from "../audits/AuditsShell";
import { ConnectorRefusedBanner } from "../connector-return/ConnectorRefusedBanner";
import type { ConnectorReturn } from "../connector-return/connectorReturn";
import ConnectorsShell, { isConnectorAreaView } from "../connectors/ConnectorsShell";
import PrivacyShell, { isPrivacyView } from "../privacy/PrivacyShell";
import { isSettingsView } from "../settings/sections";
import SettingsShell from "../settings/SettingsShell";
import { Page, useIsInsidePage } from "../ui/layout";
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
    <Banner
      status="warning"
      role="alert"
      title={<Heading level={2}>View unavailable</Heading>}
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
  const retryAction = error instanceof ScreenLoadError
    ? <GuardedReloadButton />
    : <Button label="Retry" onClick={() => void router.invalidate()} />;
  const content = (
    <Banner
      status="error"
      role="alert"
      title={<Heading level={2}>Could not load this view</Heading>}
      description="The page could not be loaded. Try again."
      endContent={retryAction}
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
