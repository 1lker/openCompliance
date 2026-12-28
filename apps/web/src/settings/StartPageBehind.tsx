import { CatchBoundary } from "@tanstack/react-router";
import { lazy, Suspense, useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { START_SCREEN_LOADERS } from "../routes/startScreens";
import {
  ShellActionsContext,
  useShellActions,
  useWorkspaceRoute,
  WorkspaceRouteSessionProvider,
  type ShellActions,
} from "../routes/workspaceRouteContext";
import { ShellPageContext } from "../ui/layout/PageContext";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { viewLabel } from "../workspace-nav";
import { roleStartView } from "../workspace-session/selectors";

const START_SCREENS = {
  overview: lazy(START_SCREEN_LOADERS.overview),
  "my-work": lazy(START_SCREEN_LOADERS["my-work"]),
  engagements: lazy(START_SCREEN_LOADERS.engagements),
  findings: lazy(START_SCREEN_LOADERS.findings),
  "assigned-policies": lazy(START_SCREEN_LOADERS["assigned-policies"]),
};

const NO_BREADCRUMBS = [] as const;
const ignore = () => undefined;
const nothing = () => null;

/**
 * The member's start page, live, for Settings to draw behind its dialog when a Settings address is loaded directly
 * (O3). It reads a session of its own (its view, no search, no navigation), so nothing it does reaches the address,
 * the shell's header or the section in the dialog. No route catches what fails here, so it catches its own: a start page
 * that cannot be drawn, for example because its code did not load, leaves the place behind the dialog empty.
 */
export function StartPageBehind({ access }: { access: WorkspaceAccess }): ReactNode {
  const session = useWorkspaceRoute();
  const shellActions = useShellActions();
  const start = roleStartView(access);
  const Screen = START_SCREENS[start];

  const startSession = useMemo(
    () => ({ ...session, view: start, shellView: start, search: "", onNavigateSearch: ignore }),
    [session, start],
  );
  const startActions = useMemo<ShellActions>(
    () => ({
      ...shellActions,
      onOwnPageHeader: ignore,
      onApiTokenCreateReady: ignore,
      onGoogleHeaderAction: ignore,
      onGoogleCloudHeaderAction: ignore,
      onSlackHeaderAction: ignore,
      onEmailDomainsHeaderAction: ignore,
      onAwsHeaderAction: ignore,
      onOktaHeaderAction: ignore,
      onRipplingHeaderAction: ignore,
    }),
    [shellActions],
  );
  const shellPage = useMemo(() => ({ header: { title: viewLabel(start, access) } }), [access, start]);

  return (
    <WorkspaceRouteSessionProvider value={startSession}>
      <ShellActionsContext.Provider value={startActions}>
        <ShellPageContext.Provider value={shellPage}>
          <PageHostProvider areaBreadcrumbs={NO_BREADCRUMBS}>
            <CatchBoundary getResetKey={() => start} errorComponent={nothing}>
              <Suspense fallback={null}>
                <Screen />
              </Suspense>
            </CatchBoundary>
          </PageHostProvider>
        </ShellPageContext.Provider>
      </ShellActionsContext.Provider>
    </WorkspaceRouteSessionProvider>
  );
}
