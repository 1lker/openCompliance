import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Theme } from "@astryxdesign/core/theme";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type ReactNode } from "react";
import WorkspaceActivity from "./activity/WorkspaceActivity";
import ApplicabilityStatements from "./applicability-statements/ApplicabilityStatements";
import { AppearanceMenu, useAppearance } from "./appearance";
import AuditEngagements from "./AuditEngagements";
import ControlRegister from "./controls/ControlRegister";
import EvidenceDocuments from "./evidence-documents/EvidenceDocuments";
import { EvidenceSections, UploadDocumentAction } from "./evidence-documents/EvidenceSections";
import { documentsSearch } from "./evidence-documents/route";
import FocusedControl, { parseControlsRoute } from "./controls/FocusedControl";
import FocusedEvidenceRequest from "./controls/FocusedEvidenceRequest";
import EvidenceWorkspace from "./evidence/EvidenceWorkspace";
import FocusedCheckException from "./evidence/FocusedCheckException";
import { parseExceptionTarget } from "./evidence/exceptionRoute";
import { EvidenceExportAction, WorkspaceSignOut } from "./EvidenceAccess";
import MembersView, { ADD_MEMBER_BUTTON_ID } from "./members/MembersView";
import ExampleRoleMenu from "./example-roles/ExampleRoleMenu";
import ExampleRoleNotice from "./example-roles/ExampleRoleNotice";
import ExternalFindings from "./ExternalFindings";
import GitHubConnection from "./GitHubConnection";
import GoogleWorkspaceConnector from "./google-workspace/GoogleWorkspaceConnector";
import OperatorOverviewWorkflow from "./overview-workflow/OperatorOverviewWorkflow";
import PolicyLibrary from "./policies/PolicyLibrary";
import FrameworkPacks from "./framework-packs/FrameworkPacks";
import { frameworkHeaderAction } from "./framework-packs/PackImportAction";
import AssignedPolicies from "./policy-acknowledgements/AssignedPolicies";
import ParticipantShell from "./policy-acknowledgements/ParticipantShell";
import ProgramScope from "./program-scope/ProgramScope";
import RiskRegister from "./risk-register/RiskRegister";
import Roadmap from "./Roadmap";
import { isProtectedView, isReadyWorkspaceState } from "./workspace-session/selectors";
import { useWorkspaceSession } from "./workspace-session/useWorkspaceSession";
import { WorkspaceEntryPending, WorkspacePending } from "./WorkspaceFeedback";
import WorkspaceOverview, { CheckTimestamp } from "./WorkspaceOverview";
import WorkspaceShell, { views } from "./WorkspaceShell";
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
    requestedId,
    requested,
    selected,
    confirmedReview404,
    restoreSelectionFocus,
    clearSelectionFocus,
    refresh,
    endSession,
    navigate,
    onNavigateSearch,
    selectCheck,
    syncReviewedEvidence,
    handleReviewNotFound,
    onAccessChange,
  } = useWorkspaceSession();
  const [memberAddRequest, setMemberAddRequest] = useState(0);
  const roleSwitch = (layout: "rail" | "collapsed" | "topbar") => access && <ExampleRoleMenu access={access} layout={layout} />;
  const [googleHeaderAction, setGoogleHeaderAction] = useState<ReactNode>(null);

  if ((!sessionResolved || (protectedView && state.kind === "loading")) && !access) {
    return <WorkspaceEntryPending appearanceMenu={appearanceMenu} />;
  }
  if (isProtectedView(view) && state.kind === "sign_in") {
    return <WorkspaceSignIn view={view} onSuccess={refresh} appearanceMenu={appearanceMenu} />;
  }
  if (access?.role === "participant") {
    return (
      <ParticipantShell access={access} appearanceMenu={appearanceMenu}
        roleSwitchMenu={roleSwitch("topbar")}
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
        ) : roleRestricted ? <EmptyState title="Assigned policies unavailable" headingLevel={2} />
          : search !== "?view=assigned-policies" || verifyingNavigation || hideProtectedContent || state.kind === "loading"
            ? <WorkspacePending view="assigned-policies" />
            : state.kind === "session_ready"
              ? <AssignedPolicies key={sessionKey} access={access} onAccessChange={onAccessChange} />
              : <Banner status="error" role="alert" title="Could not verify workspace session."
                endContent={<Button label="Retry" onClick={refresh} />} />}
      </ParticipantShell>
    );
  }

  const documentsAvailable = access?.role === "operator" && access.workspaceId !== "demo";
  let content: ReactNode;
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
        description={checkView
          ? "You do not have permission to view these checks."
          : "You do not have permission to view this workspace area."}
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
  } else if (view === "engagements" && access) {
    content = (
      <AuditEngagements
        key={sessionKey}
        access={access}
        search={search}
        verifyingNavigation={verifyingNavigation}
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
      <ControlRegister key={sessionKey} access={access} onAccessChange={onAccessChange} />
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
  } else if (focusedException && access?.role === "operator") {
    content = verifyingNavigation ? <WorkspacePending view="evidence" /> : (
      <FocusedCheckException key={`${sessionKey}:${search}`} access={access} target={parseExceptionTarget(search)}
        onAccessChange={onAccessChange} />
    );
  } else if (view === "evidence" && requestedId !== null && !requested) {
    content = (
      <EmptyState
        title="Check unavailable"
        description="This check could not be found in the current workspace."
        headingLevel={2}
        actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>}
      />
    );
  } else if (view === "evidence" && selected) {
    content = (
      <>
        {documentsAvailable && <EvidenceSections current="checks" />}
        <EvidenceWorkspace
          checks={checks}
          check={selected}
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
        actions={access?.role === "operator" && view === "google-workspace" && !roleRestricted && !verifyingNavigation ? (
          googleHeaderAction
        ) : access?.role === "operator" && view === "members" && !roleRestricted && !verifyingNavigation ? (
          <Button id={ADD_MEMBER_BUTTON_ID} label="Add member" variant="primary" onClick={() => setMemberAddRequest((count) => count + 1)} />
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
    </Theme>
  );
}
