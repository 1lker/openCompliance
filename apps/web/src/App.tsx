import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { LayerProvider } from "@astryxdesign/core/Layer";
import { Link } from "@astryxdesign/core/Link";
import { Theme } from "@astryxdesign/core/theme";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type ReactNode } from "react";
import WorkspaceActivity from "./activity/WorkspaceActivity";
import ApplicabilityStatements from "./applicability-statements/ApplicabilityStatements";
import { AppearanceMenu, useAppearance } from "./appearance";
import AuditEngagements, { CREATE_ENGAGEMENT_BUTTON_ID } from "./AuditEngagements";
import ControlRegister, { NEW_CONTROL_BUTTON_ID } from "./controls/ControlRegister";
import EvidenceDocuments from "./evidence-documents/EvidenceDocuments";
import { EvidenceSections, UploadDocumentAction } from "./evidence-documents/EvidenceSections";
import { documentsSearch } from "./evidence-documents/route";
import FocusedControl, { parseControlsRoute } from "./controls/FocusedControl";
import FocusedEvidenceRequest from "./controls/FocusedEvidenceRequest";
import EvidenceWorkspace from "./evidence/EvidenceWorkspace";
import FocusedCheckException from "./evidence/FocusedCheckException";
import { parseExceptionTarget } from "./evidence/exceptionRoute";
import { parseEvidenceRoute } from "./evidence/route";
import { EvidenceExportAction, WorkspaceSignOut } from "./EvidenceAccess";
import MembersView, { ADD_MEMBER_BUTTON_ID } from "./members/MembersView";
import ConnectorInventory, { VALIDATE_CONNECTORS_BUTTON_ID } from "./connectors/ConnectorInventory";
import ExampleRoleMenu from "./example-roles/ExampleRoleMenu";
import ExampleRoleNotice from "./example-roles/ExampleRoleNotice";
import ExternalFindings from "./ExternalFindings";
import GitHubConnection from "./GitHubConnection";
import GoogleWorkspaceConnector from "./google-workspace/GoogleWorkspaceConnector";
import GoogleCloudConnection from "./google-cloud/GoogleCloudConnection";
import MyWork, { MY_WORK_DESCRIPTION } from "./my-work/MyWork";
import OperatorOverviewWorkflow from "./overview-workflow/OperatorOverviewWorkflow";
import PolicyLibrary from "./policies/PolicyLibrary";
import FrameworkPacks from "./framework-packs/FrameworkPacks";
import { frameworkHeaderAction } from "./framework-packs/PackImportAction";
import AssignedPolicies from "./policy-acknowledgements/AssignedPolicies";
import ParticipantShell from "./policy-acknowledgements/ParticipantShell";
import ProgramScope from "./program-scope/ProgramScope";
import RiskRegister from "./risk-register/RiskRegister";
import VendorRegister from "./vendors/VendorRegister";
import SetupCheck, { SetupCheckAction } from "./setup-check/SetupCheck";
import { useSetupCheck } from "./setup-check/useSetupCheck";
import { SigningKeySection } from "./handoff-package/SigningKeySection";
import NotificationsView, { NOTIFICATIONS_DESCRIPTION, NotificationsAction } from "./notifications/NotificationsView";
import { useNotifications } from "./notifications/useNotifications";
import Roadmap from "./Roadmap";
import TestCatalog from "./test-catalog/TestCatalog";
import { isProtectedView, isReadyWorkspaceState } from "./workspace-session/selectors";
import { useWorkspaceSession } from "./workspace-session/useWorkspaceSession";
import { WorkspaceEntryPending, WorkspacePending } from "./WorkspaceFeedback";
import WorkspaceOverview, { CheckTimestamp } from "./WorkspaceOverview";
import WorkspaceShell, { views } from "./WorkspaceShell";
import WorkspaceSignIn from "./WorkspaceSignIn";

const accessGuidance =
  "Ask an operator of this workspace for access. Operators issue sign-in codes on the server that runs Open Compliance.";
const demoAccessGuidance =
  "This public demo has no sign-in, so these views stay closed here. Run your own copy of Open Compliance to use them.";

function WorkspaceApp({
  appearanceMenu,
  railAppearanceMenu,
  collapsedAppearanceMenu,
}: {
  appearanceMenu: ReactNode;
  railAppearanceMenu: ReactNode;
  collapsedAppearanceMenu: ReactNode;
}) {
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
    overview,
    access,
    sessionResolved,
    sessionKey,
    signOutState,
    verifyingNavigation,
    hideProtectedContent,
    checks,
    nextCursor,
    requested,
    selected,
    openingId,
    unavailable,
    confirmedReview404,
    restoreSelectionFocus,
    clearSelectionFocus,
    refresh,
    signedIn,
    endSession,
    navigate,
    onNavigateSearch,
    selectCheck,
    syncReviewedEvidence,
    handleReviewNotFound,
    onAccessChange,
  } = useWorkspaceSession();
  const [memberAddRequest, setMemberAddRequest] = useState(0);
  const [controlCreateRequest, setControlCreateRequest] = useState(0);
  const [engagementCreateRequest, setEngagementCreateRequest] = useState(0);
  const [connectorValidateRequest, setConnectorValidateRequest] = useState(0);
  const roleSwitch = (layout: "rail" | "collapsed" | "topbar") => access && <ExampleRoleMenu access={access} layout={layout} />;
  const [googleHeaderAction, setGoogleHeaderAction] = useState<ReactNode>(null);
  const [googleCloudHeaderAction, setGoogleCloudHeaderAction] = useState<ReactNode>(null);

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

  if ((!sessionResolved || (protectedView && state.kind === "loading")) && !access) {
    return <WorkspaceEntryPending appearanceMenu={appearanceMenu} />;
  }
  if (isProtectedView(view) && state.kind === "sign_in") {
    return <WorkspaceSignIn view={view} onSuccess={signedIn} appearanceMenu={appearanceMenu} />;
  }
  if (access?.role === "participant") {
    return (
      <ParticipantShell access={access} appearanceMenu={appearanceMenu} roleSwitchMenu={roleSwitch("topbar")}
        view={view === "my-work" ? "my-work" : "assigned-policies"}
        description={view === "my-work" ? MY_WORK_DESCRIPTION : undefined} onNavigate={navigate}
        signOutControl={<WorkspaceSignOut busy={signOutState.busy} onSignOut={() => void signOutState.signOut()} />}>
        {signOutState.error && <Banner status="error" role="alert" title={signOutState.error} />}
        <ExampleRoleNotice />
        {view === "google-workspace" ? (
          <EmptyState
            title="View unavailable"
            description="This view is not available for your current workspace role."
            headingLevel={2}
            actions={
              <Link href={views["assigned-policies"].href} hasUnderline onClick={navigate}>
                Go to assigned policies
              </Link>
            }
          />
        ) : roleRestricted ? <EmptyState title={view === "my-work" ? "My work unavailable" : "Assigned policies unavailable"} headingLevel={2} />
          : search !== `?view=${view}` || verifyingNavigation || hideProtectedContent || state.kind === "loading"
            ? <WorkspacePending view={view} />
            : state.kind === "session_ready"
              ? view === "my-work"
                ? <MyWork key={sessionKey} access={access} onAccessChange={onAccessChange} />
                : <AssignedPolicies key={sessionKey} access={access} onAccessChange={onAccessChange} />
              : <Banner status="error" role="alert" title="Could not verify workspace session."
                endContent={<Button label="Retry" onClick={refresh} />} />}
      </ParticipantShell>
    );
  }

  const documentsAvailable = access?.role === "operator" && access.workspaceId !== "demo";
  let content: ReactNode;
  let vendorHeader = false;
  if (view === "roadmap") {
    content = <Roadmap />;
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
    content = (
      <EmptyState
        title="View unavailable"
        description="This view is not available for your current workspace role."
        headingLevel={2}
        actions={
          <Link href={access.role === "tester" ? views.findings.href : views.overview.href} hasUnderline>
            {access.role === "tester" ? "Go to external findings" : "Back to overview"}
          </Link>
        }
      />
    );
  } else if (view === "my-work" && access) {
    content = verifyingNavigation ? (
      <WorkspacePending view="my-work" />
    ) : (
      <MyWork key={sessionKey} access={access} onAccessChange={onAccessChange} />
    );
  } else if (view === "github") {
    content = (
      <>
        <Link href={views.evidence.href} hasUnderline>Back to evidence</Link>
        <GitHubConnection key={sessionKey} />
      </>
    );
  } else if (view === "google-workspace" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="google-workspace" />
    ) : (
      <GoogleWorkspaceConnector
        key={sessionKey}
        access={access}
        onAccessChange={onAccessChange}
        onHeaderAction={setGoogleHeaderAction}
      />
    );
  } else if (view === "google-cloud" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="google-cloud" />
    ) : (
      <GoogleCloudConnection
        key={sessionKey}
        access={access}
        onAccessChange={onAccessChange}
        onHeaderAction={setGoogleCloudHeaderAction}
      />
    );
  } else if (view === "engagements" && access) {
    content = (
      <AuditEngagements
        key={sessionKey}
        access={access}
        search={search}
        verifyingNavigation={verifyingNavigation}
        createRequest={engagementCreateRequest}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  } else if (view === "findings" && access) {
    content = (
      <ExternalFindings
        key={sessionKey}
        access={access}
        search={search}
        verifyingNavigation={verifyingNavigation}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  } else if (view === "controls" && access?.role === "operator") {
    const route = parseControlsRoute(search);
    content = verifyingNavigation ? (
      <WorkspacePending view="controls" />
    ) : route.kind === "catalogue" ? (
      <ControlRegister
        key={sessionKey}
        access={access}
        search={search}
        createRequest={controlCreateRequest}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    ) : route.kind === "evidence-request" ? (
      <FocusedEvidenceRequest key={`${sessionKey}:${search}`} access={access} focus={route.focus} onAccessChange={onAccessChange} />
    ) : (
      <FocusedControl key={`${sessionKey}:${search}`} access={access} focus={route.focus} onAccessChange={onAccessChange} />
    );
  } else if (view === "activity" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="activity" />
    ) : (
      <WorkspaceActivity key={sessionKey} access={access} onAccessChange={onAccessChange} />
    );
  } else if (view === "members" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="members" />
    ) : (
      <MembersView key={sessionKey} access={access} addRequest={memberAddRequest} onAccessChange={onAccessChange} />
    );
  } else if (view === "connectors" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="connectors" />
    ) : (
      <ConnectorInventory key={sessionKey} access={access} validateRequest={connectorValidateRequest}
        onAccessChange={onAccessChange} />
    );
  } else if (view === "setup-check" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="setup-check" />
    ) : (
      <VStack gap={6}>
        <SetupCheck state={setupCheck.state} onRerun={setupCheck.rerun} />
        <SigningKeySection key={sessionKey} access={access} onAccessChange={onAccessChange} />
      </VStack>
    );
  } else if (view === "notifications" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="notifications" />
    ) : (
      <NotificationsView controller={notifications} />
    );
  } else if (view === "program-scope" && access?.role === "operator") {
    content = (
      <ProgramScope
        key={sessionKey}
        access={access}
        search={search}
        verifyingNavigation={verifyingNavigation}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  } else if (view === "risk-register" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="risk-register" />
    ) : (
      <RiskRegister key={sessionKey} access={access} onAccessChange={onAccessChange} />
    );
  } else if (view === "vendors" && (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo") {
    vendorHeader = !verifyingNavigation;
    content = verifyingNavigation ? (
      <WorkspacePending view="vendors" />
    ) : (
      <VendorRegister key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange} />
    );
  } else if (view === "applicability-statements" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="applicability-statements" />
    ) : (
      <ApplicabilityStatements key={sessionKey} access={access} onAccessChange={onAccessChange} />
    );
  } else if (view === "policies" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="policies" />
    ) : (
      <PolicyLibrary key={sessionKey} access={access} onAccessChange={onAccessChange} />
    );
  } else if (evidenceDocuments && access?.role === "operator") {
    content = (
      <EvidenceDocuments key={sessionKey} access={access} search={search}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    );
  } else if (view === "frameworks" && access?.role === "operator") {
    content = verifyingNavigation ? (
      <WorkspacePending view="frameworks" />
    ) : (
      <FrameworkPacks key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange} />
    );
  } else if (view === "tests" && (access?.role === "operator" || access?.role === "reviewer")) {
    content = verifyingNavigation ? (
      <WorkspacePending view="tests" />
    ) : (
      <TestCatalog key={sessionKey} access={access} search={search} onAccessChange={onAccessChange} />
    );
  } else if (focusedException && access?.role === "operator") {
    content = verifyingNavigation ? <WorkspacePending view="evidence" /> : (
      <FocusedCheckException key={`${sessionKey}:${search}`} access={access} target={parseExceptionTarget(search)}
        onAccessChange={onAccessChange} />
    );
  } else if (view === "evidence" && unavailable) {
    content = (
      <EmptyState
        title="Check unavailable"
        description="This check could not be found in the current workspace."
        headingLevel={2}
        actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>}
      />
    );
  } else if (view === "evidence" && (selected || openingId !== null)) {
    content = (
      <>
        {documentsAvailable && <EvidenceSections current="checks" />}
        <EvidenceWorkspace
          checks={checks}
          cursor={parseEvidenceRoute(search).cursor}
          nextCursor={nextCursor}
          check={selected}
          openingId={openingId ?? undefined}
          access={access}
          confirmedReview404={confirmedReview404}
          openDetail={requested !== undefined}
          restoreSelectionFocus={restoreSelectionFocus}
          onFocusRestored={clearSelectionFocus}
          onEvidenceSynced={syncReviewedEvidence}
          onReviewNotFound={handleReviewNotFound}
          onAccessChange={onAccessChange}
          onSelect={selectCheck}
        />
      </>
    );
  } else if (view === "evidence" && documentsAvailable) {
    content = (
      <>
        <EvidenceSections current="checks" />
        <EmptyState title="No checks yet" description="Recorded check results will appear here." headingLevel={2} />
      </>
    );
  } else if (view === "overview" && access?.role === "operator") {
    content = (
      <OperatorOverviewWorkflow
        key={`operator-overview:${sessionKey}`}
        access={access}
        sessionKey={sessionKey}
        overview={overview}
        onAccessChange={onAccessChange}
      />
    );
  } else {
    content = overview && overview.total > 0 ? (
      <WorkspaceOverview overview={overview} />
    ) : (
      <EmptyState title="No checks yet" description="Recorded check results will appear here." headingLevel={2} />
    );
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
        description={view === "my-work" && !roleRestricted ? MY_WORK_DESCRIPTION
          : view === "notifications" && !roleRestricted ? NOTIFICATIONS_DESCRIPTION : undefined}
        hasOwnHeader={vendorHeader}
        actions={access?.role === "operator" && view === "google-workspace" && !roleRestricted && !verifyingNavigation ? (
          googleHeaderAction
        ) : access?.role === "operator" && view === "google-cloud" && !roleRestricted && !verifyingNavigation ? (
          googleCloudHeaderAction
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
            onClick={() => setEngagementCreateRequest((count) => count + 1)} />
        ) : access?.role === "operator" && view === "connectors" && !roleRestricted && !verifyingNavigation ? (
          <Button id={VALIDATE_CONNECTORS_BUTTON_ID} label="Validate GitHub" variant="primary"
            onClick={() => setConnectorValidateRequest((count) => count + 1)} />
        ) : access?.role === "operator" && view === "notifications" && !verifyingNavigation && !roleRestricted ? (
          <NotificationsAction controller={notifications} />
        ) : access?.role === "operator" && view === "setup-check" && !verifyingNavigation && !roleRestricted ? (
          <SetupCheckAction state={setupCheck.state} onRerun={setupCheck.rerun} />
        ) : evidenceDocuments && access?.role === "operator" && !hideProtectedContent ? (
          <UploadDocumentAction />
        ) : view === "evidence" && documentsAvailable && !focusedException && !selected && state.kind !== "loading" && !hideProtectedContent ? (
          <UploadDocumentAction onOpenDocuments={() => onNavigateSearch(documentsSearch)} />
        ) : access && view === "evidence" && !focusedException && !evidenceDocuments && selected && !hideProtectedContent && access.role !== "tester" ? (
          <EvidenceExportAction
            key={`${sessionKey}:${selected.id}`}
            access={access}
            checkId={selected.id}
            bundleAvailable={selected.bundleAvailable === true}
            onEnd={endSession}
          />
        ) : access?.role === "operator" && view === "frameworks" && !verifyingNavigation && !hideProtectedContent
          ? frameworkHeaderAction(search, { access, onNavigateSearch, onAccessChange })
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
        {content}
      </WorkspaceShell>
    </div>
  );
}

export default function App() {
  const { appearance, setAppearance, theme } = useAppearance();
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <LayerProvider>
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
      </LayerProvider>
    </Theme>
  );
}
