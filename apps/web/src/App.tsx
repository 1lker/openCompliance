import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { LayerProvider } from "@astryxdesign/core/Layer";
import { Link } from "@astryxdesign/core/Link";
import { Theme } from "@astryxdesign/core/theme";
import { VStack } from "@astryxdesign/core/VStack";
import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { AppearanceMenu, useAppearance } from "./appearance";
import { CREATE_ENGAGEMENT_BUTTON_ID } from "./AuditEngagements";
import { NEW_CONTROL_BUTTON_ID } from "./controls/ControlRegister";
import { parseControlsRoute } from "./controls/FocusedControl";
import { ConnectorRefusedBanner } from "./connector-return/ConnectorRefusedBanner";
import { useRefusedForRole } from "./connector-return/useRefusedForRole";
import { createWorkspaceQueryClient, useQuerySessionScope } from "./data/queryClient";
import { EvidenceSections, UploadDocumentAction } from "./evidence-documents/EvidenceSections";
import { isEvidenceDocumentsRoute } from "./evidence-documents/route";
import { EvidenceExportAction, WorkspaceSignOut } from "./EvidenceAccess";
import { isFocusedExceptionRoute } from "./evidence/exceptionRoute";
import { ADD_MEMBER_BUTTON_ID } from "./members/MembersView";
import { VALIDATE_CONNECTORS_BUTTON_ID } from "./connectors/ConnectorInventory";
import ExampleRoleMenu from "./example-roles/ExampleRoleMenu";
import ExampleRoleNotice from "./example-roles/ExampleRoleNotice";
import { MY_WORK_DESCRIPTION } from "./my-work/MyWork";
import { frameworkHeaderAction } from "./framework-packs/PackImportAction";
import ParticipantShell from "./policy-acknowledgements/ParticipantShell";
import { SetupCheckAction } from "./setup-check/SetupCheck";
import { useSetupCheck } from "./setup-check/useSetupCheck";
import { NOTIFICATIONS_DESCRIPTION, NotificationsAction } from "./notifications/NotificationsView";
import { useNotifications } from "./notifications/useNotifications";
import { createWorkspaceRouter, useRouteSessionAccess } from "./routes/router";
import { ViewUnavailable, WorkspaceRouteOutlet } from "./routes/WorkspaceRouteOutlet";
import { ShellActionsContext, useWorkspaceRoute, WorkspaceSessionProvider } from "./routes/workspaceRouteContext";
import { isProtectedView, isReadyWorkspaceState } from "./workspace-session/selectors";
import { participantRestrictedViews } from "./workspace-session/useWorkspaceSession";
import { WorkspaceEntryPending, WorkspacePending } from "./WorkspaceFeedback";
import { CheckTimestamp } from "./WorkspaceOverview";
import WorkspaceShell, { views } from "./WorkspaceShell";
import { viewDescription, type View } from "./workspace-nav";
import WorkspaceSignIn from "./WorkspaceSignIn";

const accessGuidance =
  "Ask an operator of this workspace for access. Operators issue sign-in codes on the server that runs Open Compliance.";
const demoAccessGuidance =
  "This public demo has no sign-in, so these views stay closed here. Run your own copy of Open Compliance to use them.";

/** The line a view's header shows under its title; a record or a section that the view's line does not describe has none. */
function headerDescription(view: View, search: string): string | undefined {
  if (view === "my-work") return MY_WORK_DESCRIPTION;
  if (view === "notifications") return NOTIFICATIONS_DESCRIPTION;
  if (view === "controls" && parseControlsRoute(search).kind !== "catalogue") return undefined;
  if (view === "evidence" && (isEvidenceDocumentsRoute(search) || isFocusedExceptionRoute(search))) return undefined;
  return viewDescription(view);
}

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
    focusedException,
    evidenceDocuments,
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
    selected,
    refresh,
    signedIn,
    endSession,
    navigate,
    onNavigateSearch,
    onAccessChange,
  } = session;
  useRouteSessionAccess(access);
  useQuerySessionScope(sessionKey, onAccessChange);
  const refusedConnector = useRefusedForRole(view, access);
  const [memberAddRequest, setMemberAddRequest] = useState(0);
  const [controlCreateRequest, setControlCreateRequest] = useState(0);
  const [engagementCreateRequested, setEngagementCreateRequested] = useState(false);
  const onEngagementCreateHandled = useCallback(() => setEngagementCreateRequested(false), []);
  // A create request belongs to the engagements view it was raised on.
  useEffect(() => {
    if (view !== "engagements") setEngagementCreateRequested(false);
  }, [view]);
  const [starterRequest, setStarterRequest] = useState(0);
  const [connectorValidateRequest, setConnectorValidateRequest] = useState(0);
  const roleSwitch = (layout: "rail" | "collapsed" | "topbar") => access && <ExampleRoleMenu access={access} layout={layout} />;
  const [googleHeaderAction, setGoogleHeaderAction] = useState<ReactNode>(null);
  const [googleCloudHeaderAction, setGoogleCloudHeaderAction] = useState<ReactNode>(null);
  const [slackHeaderAction, setSlackHeaderAction] = useState<ReactNode>(null);
  const [emailDomainsHeaderAction, setEmailDomainsHeaderAction] = useState<ReactNode>(null);
  const [awsHeaderAction, setAwsHeaderAction] = useState<ReactNode>(null);
  const [oktaHeaderAction, setOktaHeaderAction] = useState<ReactNode>(null);

  const setupCheck = useSetupCheck(
    view === "setup-check" && access?.role === "operator" ? access : undefined,
    sessionKey,
    onAccessChange,
  );
  const notifications = useNotifications(
    view === "notifications" && access?.role === "operator" ? access : undefined,
    sessionKey,
    onAccessChange,
  );
  const shellActions = {
    memberAddRequest,
    controlCreateRequest,
    engagementCreateRequested,
    onEngagementCreateHandled,
    starterRequest,
    connectorValidateRequest,
    setupCheck,
    notifications,
    onGoogleHeaderAction: setGoogleHeaderAction,
    onGoogleCloudHeaderAction: setGoogleCloudHeaderAction,
    onSlackHeaderAction: setSlackHeaderAction,
    onEmailDomainsHeaderAction: setEmailDomainsHeaderAction,
    onAwsHeaderAction: setAwsHeaderAction,
    onOktaHeaderAction: setOktaHeaderAction,
  };

  if ((!sessionResolved || (protectedView && state.kind === "loading")) && !access) {
    return <WorkspaceEntryPending appearanceMenu={appearanceMenu} />;
  }
  if (isProtectedView(view) && state.kind === "sign_in") {
    return <WorkspaceSignIn view={view} onSuccess={signedIn} appearanceMenu={appearanceMenu} />;
  }
  if (access?.role === "participant") {
    const connectorDenied = participantRestrictedViews.has(view);
    const toAssignedPolicies = (
      <Link href={views["assigned-policies"].href} hasUnderline onClick={navigate}>Go to assigned policies</Link>
    );
    return (
      <ParticipantShell access={access} appearanceMenu={appearanceMenu} roleSwitchMenu={roleSwitch("topbar")}
        view={connectorDenied ? view : view === "my-work" ? "my-work" : "assigned-policies"}
        description={view === "my-work" ? MY_WORK_DESCRIPTION : undefined} onNavigate={navigate}
        signOutControl={<WorkspaceSignOut busy={signOutState.busy} onSignOut={() => void signOutState.signOut()} />}>
        {signOutState.error && <Banner status="error" role="alert" title={signOutState.error} />}
        <ExampleRoleNotice />
        {connectorDenied ? (
          refusedConnector ? <ConnectorRefusedBanner returned={refusedConnector} back={toAssignedPolicies} /> : (
            <EmptyState
              title="View unavailable"
              description="This view is not available for your current workspace role."
              headingLevel={2}
              actions={toAssignedPolicies}
            />
          )
        ) : roleRestricted ? <EmptyState title={view === "my-work" ? "My work unavailable" : "Assigned policies unavailable"} headingLevel={2} />
          : search !== `?view=${view}` || verifyingNavigation || hideProtectedContent || state.kind === "loading"
            ? <WorkspacePending view={view} />
            : state.kind === "session_ready"
              ? <WorkspaceRouteOutlet view={view} />
              : <Banner status="error" role="alert" title="Could not verify workspace session."
                endContent={<Button label="Retry" onClick={refresh} />} />}
      </ParticipantShell>
    );
  }

  const documentsAvailable = access?.role === "operator" && access.workspaceId !== "demo";
  let content: ReactNode;
  let vendorHeader = false;
  if (needsTesterHomeRedirect) {
    content = <WorkspacePending view="findings" />;
  } else if (isProtectedView(view) && (state.kind === "loading" || hideProtectedContent)) {
    content = <WorkspacePending view={view} />;
  } else if (protectedView && state.kind === "denied") {
    content = (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>{checkView ? "Evidence access unavailable" : "Workspace access unavailable"}</Heading>}
        description={(
          <>
            {checkView
              ? "You do not have permission to view these checks."
              : "You do not have permission to view this workspace area."} {state.publicDemo ? demoAccessGuidance : accessGuidance}
            {view !== "overview" && <> <Link href={views.overview.href} hasUnderline>Back to overview</Link></>}
          </>
        )}
      />
    );
  } else if (protectedView && state.kind === "error") {
    content = (
      <VStack as="section" gap={0} aria-labelledby="workspace-error-heading">
        {view === "evidence" && documentsAvailable && <EvidenceSections current="checks" />}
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
    content = <ViewUnavailable access={access} refused={refusedConnector} />;
  } else {
    content = <WorkspaceRouteOutlet view={view} />;
    vendorHeader = view === "vendors" && !verifyingNavigation
      && (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo";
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
        roleSwitchMenu={roleSwitch("rail")}
        collapsedRoleSwitchMenu={roleSwitch("collapsed")}
        onNavigate={navigate}
        description={roleRestricted ? undefined : headerDescription(view, search)}
        hasOwnHeader={vendorHeader}
        actions={access?.role === "operator" && view === "google-workspace" && !roleRestricted && !verifyingNavigation ? (
          googleHeaderAction
        ) : access?.role === "operator" && view === "google-cloud" && !roleRestricted && !verifyingNavigation ? (
          googleCloudHeaderAction
        ) : access?.role === "operator" && view === "slack" && !roleRestricted && !verifyingNavigation ? (
          slackHeaderAction
        ) : access?.role === "operator" && view === "email-domains" && !roleRestricted && !verifyingNavigation ? (
          emailDomainsHeaderAction
        ) : access?.role === "operator" && view === "aws" && !roleRestricted && !verifyingNavigation ? (
          awsHeaderAction
        ) : access?.role === "operator" && view === "okta" && !roleRestricted && !verifyingNavigation ? (
          oktaHeaderAction
        ) : view === "my-work" && (access?.role === "operator" || access?.role === "reviewer") && !roleRestricted ? (
          <Button label="Program overview" href={views.overview.href} variant="secondary" />
        ) : access?.role === "operator" && view === "controls" && parseControlsRoute(search).kind === "catalogue"
          && !roleRestricted && !verifyingNavigation ? (
          <Button id={NEW_CONTROL_BUTTON_ID} label="New control" variant="primary"
            onClick={() => setControlCreateRequest((count) => count + 1)} />
        ) : access?.role === "operator" && view === "members" && !roleRestricted && !verifyingNavigation ? (
          <Button id={ADD_MEMBER_BUTTON_ID} label="Add member" variant="primary" onClick={() => setMemberAddRequest((count) => count + 1)} />
        ) : access?.role === "operator" && view === "engagements" && !roleRestricted && !verifyingNavigation ? (
          <Button id={CREATE_ENGAGEMENT_BUTTON_ID} label="Create engagement" variant="primary"
            onClick={() => setEngagementCreateRequested(true)} />
        ) : access?.role === "operator" && view === "connectors" && !roleRestricted && !verifyingNavigation ? (
          <Button id={VALIDATE_CONNECTORS_BUTTON_ID} label="Validate GitHub" variant="primary"
            onClick={() => setConnectorValidateRequest((count) => count + 1)} />
        ) : access?.role === "operator" && view === "notifications" && !verifyingNavigation && !roleRestricted ? (
          <NotificationsAction controller={notifications} />
        ) : access?.role === "operator" && view === "setup-check" && !verifyingNavigation && !roleRestricted ? (
          <SetupCheckAction state={setupCheck.state} onRerun={setupCheck.rerun} />
        ) : evidenceDocuments && access?.role === "operator" && !hideProtectedContent ? (
          <UploadDocumentAction />
        ) : access && view === "evidence" && !focusedException && !evidenceDocuments && selected && !hideProtectedContent && access.role !== "tester" ? (
          <EvidenceExportAction
            key={`${sessionKey}:${selected.id}`}
            access={access}
            checkId={selected.id}
            bundleAvailable={selected.bundleAvailable === true}
            onEnd={endSession}
          />
        ) : access?.role === "operator" && view === "frameworks" && !verifyingNavigation && !hideProtectedContent
          ? frameworkHeaderAction(search, { access, onNavigateSearch, onAccessChange, onAddStarter: () => setStarterRequest((count) => count + 1) })
          : undefined}
      >
        {signOutState.error && (
          <Banner status="error" role="alert" title={signOutState.error} />
        )}
        <ExampleRoleNotice />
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
        <ShellActionsContext.Provider value={shellActions}>{content}</ShellActionsContext.Provider>
      </WorkspaceShell>
    </div>
  );
}

function WorkspaceRoot() {
  const { appearance, setAppearance, theme } = useAppearance();
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <LayerProvider>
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
      </LayerProvider>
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
