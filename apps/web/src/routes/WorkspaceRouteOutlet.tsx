import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { Outlet, useRouter, useRouterState, type ErrorComponentProps } from "@tanstack/react-router";
import AuditsShell from "../audits/AuditsShell";
import ConnectorsShell from "../connectors/ConnectorsShell";
import PrivacyShell, { isPrivacyView } from "../privacy/PrivacyShell";
import { isSettingsView, settingsSectionForView } from "../settings/sections";
import { SettingsPageHost } from "../settings/SettingsShell";
import { reloadForNewVersion } from "../shared/newVersion";
import { Page, PageFailure, useIsInsidePage } from "../ui/layout";
import { pageTypeForView, WorkspacePending } from "../WorkspaceFeedback";
import type { WorkspaceView } from "../workspace-session/types";
import { GuardedReloadButton } from "./GuardedReloadButton";
import { matchInnerSidebarShell } from "./innerSidebarRoutes";
import { viewForPath } from "./paths";
import { ViewUnavailable } from "./ViewUnavailable";
import { useWorkspaceRoute } from "./workspaceRouteContext";

export { ViewUnavailable };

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

export function WorkspaceRouteError({ error }: ErrorComponentProps) {
  const { t } = useTranslation("shell-home");
  const insidePage = useIsInsidePage();
  const router = useRouter();
  const { access } = useWorkspaceRoute();
  const codeMissing = error instanceof ScreenLoadError;
  useEffect(() => {
    if (codeMissing) reloadForNewVersion();
  }, [codeMissing]);
  if (error instanceof ViewRestrictedError && access) return <ViewUnavailable access={access} view={error.view} />;
  const retryProps = error instanceof ScreenLoadError
    ? { action: <GuardedReloadButton /> }
    : { onRetry: () => void router.invalidate() };
  const content = (
    <PageFailure
      kind="load"
      headingLevel={2}
      title={t("states.loadView")}
      description={t("states.retryView")}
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
