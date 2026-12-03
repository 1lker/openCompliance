import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Theme } from "@astryxdesign/core/theme";
import { VStack } from "@astryxdesign/core/VStack";
import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { useState, type ReactNode } from "react";
import { AppearanceMenu, useAppearance } from "./appearance";
import { createWorkspaceQueryClient, useQuerySessionScope } from "./data/queryClient";
import { EvidenceExportAction, WorkspaceSignOut } from "./EvidenceAccess";
import { ADD_MEMBER_BUTTON_ID } from "./members/MembersView";
import ParticipantShell from "./policy-acknowledgements/ParticipantShell";
import { createWorkspaceRouter, useRouteSessionAccess } from "./routes/router";
import { ViewUnavailable, WorkspaceRouteOutlet } from "./routes/WorkspaceRouteOutlet";
import { MemberAddRequestContext, useWorkspaceRoute, WorkspaceSessionProvider } from "./routes/workspaceRouteContext";
import { isProtectedView, isReadyWorkspaceState } from "./workspace-session/selectors";
import { WorkspaceEntryPending, WorkspacePending } from "./WorkspaceFeedback";
import { CheckTimestamp } from "./WorkspaceOverview";
import WorkspaceShell from "./WorkspaceShell";
import WorkspaceSignIn from "./WorkspaceSignIn";

function WorkspaceApp({
  appearanceMenu,
  railAppearanceMenu,
  collapsedAppearanceMenu,
}: {
  appearanceMenu: ReactNode;
  railAppearanceMenu: ReactNode;
  collapsedAppearanceMenu: ReactNode;
}) {
  const session = useWorkspaceRoute();
  const {
    search,
    view,
    shellView,
    checkView,
    protectedView,
    roleRestricted,
    needsTesterHomeRedirect,
    state,
    access,
    sessionResolved,
    sessionKey,
    signOutState,
    verifyingNavigation,
    hideProtectedContent,
    focusedException,
    selected,
    refresh,
    endSession,
    navigate,
  } = session;
  useRouteSessionAccess(access);
  useQuerySessionScope(sessionKey, session.onAccessChange);
  const [memberAddRequest, setMemberAddRequest] = useState(0);

  if ((!sessionResolved || (protectedView && state.kind === "loading")) && !access) {
    return <WorkspaceEntryPending appearanceMenu={appearanceMenu} />;
  }
  if (isProtectedView(view) && state.kind === "sign_in") {
    return <WorkspaceSignIn view={view} onSuccess={refresh} appearanceMenu={appearanceMenu} />;
  }
  if (access?.role === "participant") {
    return (
      <ParticipantShell workspaceId={access.workspaceId} appearanceMenu={appearanceMenu}
        signOutControl={<WorkspaceSignOut busy={signOutState.busy} onSignOut={() => void signOutState.signOut()} />}>
        {signOutState.error && <Banner status="error" role="alert" title={signOutState.error} />}
        {roleRestricted ? <EmptyState title="Assigned policies unavailable" headingLevel={2} />
          : search !== "?view=assigned-policies" || verifyingNavigation || hideProtectedContent || state.kind === "loading"
            ? <WorkspacePending view="assigned-policies" />
            : state.kind === "session_ready"
              ? <WorkspaceRouteOutlet view="assigned-policies" />
              : <Banner status="error" role="alert" title="Could not verify workspace session."
                endContent={<Button label="Retry" onClick={refresh} />} />}
      </ParticipantShell>
    );
  }

  let content: ReactNode;
  if (view === "roadmap") {
    content = <WorkspaceRouteOutlet view="roadmap" />;
  } else if (needsTesterHomeRedirect) {
    content = <WorkspacePending view="findings" />;
  } else if (isProtectedView(view) && (state.kind === "loading" || hideProtectedContent)) {
    content = <WorkspacePending view={view} />;
  } else if (protectedView && state.kind === "denied") {
    content = (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>{checkView ? "Evidence access unavailable" : "Workspace access unavailable"}</Heading>}
        description={checkView
          ? "You do not have permission to view these checks."
          : "You do not have permission to view this workspace area."}
      />
    );
  } else if (protectedView && state.kind === "error") {
    content = (
      <VStack as="section" gap={0} aria-labelledby="workspace-error-heading">
        <Banner
          status="error"
          role="alert"
          title={(
            <Heading level={2} id="workspace-error-heading">
              {checkView ? "Could not load evidence" : "Could not verify workspace session"}
            </Heading>
          )}
          description={checkView
            ? "The checks could not be retrieved. Try again."
            : "Your workspace session could not be verified. Try again."}
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      </VStack>
    );
  } else if (roleRestricted && access) {
    content = <ViewUnavailable access={access} />;
  } else {
    content = <WorkspaceRouteOutlet view={view} />;
  }

  return (
    <div className="workspace-app" onClick={navigate}>
      <WorkspaceShell
        view={shellView}
        access={access}
        appearanceMenu={appearanceMenu}
        railAppearanceMenu={railAppearanceMenu}
        collapsedAppearanceMenu={collapsedAppearanceMenu}
        signOutControl={access && (
          <WorkspaceSignOut busy={signOutState.busy} onSignOut={() => void signOutState.signOut()} />
        )}
        collapsedSignOutControl={access && (
          <WorkspaceSignOut busy={signOutState.busy} onSignOut={() => void signOutState.signOut()} isCompact />
        )}
        onNavigate={navigate}
        actions={access?.role === "operator" && view === "members" && !roleRestricted && !verifyingNavigation ? (
          <Button id={ADD_MEMBER_BUTTON_ID} label="Add member" variant="primary" onClick={() => setMemberAddRequest((count) => count + 1)} />
        ) : access && view === "evidence" && !focusedException && selected && !hideProtectedContent && access.role !== "tester" ? (
          <EvidenceExportAction
            key={`${sessionKey}:${selected.id}`}
            access={access}
            checkId={selected.id}
            bundleAvailable={selected.bundleAvailable === true}
            onEnd={endSession}
          />
        ) : undefined}
      >
        {signOutState.error && (
          <Banner status="error" role="alert" title={signOutState.error} />
        )}
        {protectedView && isReadyWorkspaceState(state) && state.stale && !verifyingNavigation && !hideProtectedContent && (
          <VStack as="section" gap={0} aria-label="Workspace refresh status">
            <Banner
              status="warning"
              role="status"
              title="Workspace data could not be refreshed"
              description={<>Showing results loaded at <CheckTimestamp value={state.loadedAt} />.</>}
              endContent={<Button label="Retry" onClick={refresh} />}
            />
          </VStack>
        )}
        <MemberAddRequestContext.Provider value={memberAddRequest}>{content}</MemberAddRequestContext.Provider>
      </WorkspaceShell>
    </div>
  );
}

function WorkspaceRoot() {
  const { appearance, setAppearance, theme } = useAppearance();
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <WorkspaceSessionProvider>
        <WorkspaceApp
          appearanceMenu={<AppearanceMenu appearance={appearance} onChange={setAppearance} />}
          railAppearanceMenu={
            <AppearanceMenu
              appearance={appearance}
              onChange={setAppearance}
              alignment="start"
              placement="above"
              showIcon
              className="workspace-rail-utility-button"
            />
          }
          collapsedAppearanceMenu={
            <AppearanceMenu
              appearance={appearance}
              onChange={setAppearance}
              alignment="start"
              placement="end"
              className="workspace-rail-icon-button"
              isIconOnly
            />
          }
        />
      </WorkspaceSessionProvider>
    </Theme>
  );
}

const queryClient = createWorkspaceQueryClient();
const router = createWorkspaceRouter(WorkspaceRoot);

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}
