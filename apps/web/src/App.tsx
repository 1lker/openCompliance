import { BackLink } from "./ui/layout/BackLink";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { InternationalizationProvider } from "@astryxdesign/core/i18n";
import turkish from "@astryxdesign/core/locales/tr-TR.generated.js";
import { LayerProvider } from "@astryxdesign/core/Layer";
import { Theme } from "@astryxdesign/core/theme";
import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Outlet, RouterProvider, useRouterState } from "@tanstack/react-router";
import { lazy, Suspense, useCallback, useEffect, useState, type ReactNode } from "react";
import { ContentStack, NavigationRoot, Page, PageFailure } from "./ui/layout";
import { useIsNarrow } from "./ui/breakpoints";
import { NavigationLinkProvider } from "./ui/layout/NavigationLink";
import { ProductNameContext } from "./ui/documentTitle";
import { workspaceBrandQuery } from "./settings/workspaceBrand";
import { AppearanceMenu, useAppearance, workspaceTheme } from "./appearance";
import { CREATE_ENGAGEMENT_BUTTON_ID } from "./AuditEngagements";
import { NEW_CONTROL_BUTTON_ID } from "./controls/ControlRegister";
import { parseControlsRoute } from "./controls/FocusedControl";
import { useRefusedForRole } from "./connector-return/useRefusedForRole";
import { createWorkspaceQueryClient, useQuerySessionScope } from "./data/queryClient";
import { useSessionActivity } from "./workspace-session/sessionActivity";
import { EvidenceSections, UploadDocumentAction } from "./evidence-documents/EvidenceSections";
import { CREATE_API_TOKEN_BUTTON_ID } from "./api-tokens/ApiTokensView";
import { ADD_MEMBER_BUTTON_ID } from "./members/MembersView";
import ExampleRoleNotice from "./example-roles/ExampleRoleNotice";
import { asksForSetup, guidesFirstRun } from "./home/FirstRunGuide";
import { frameworkHeaderAction } from "./framework-packs/PackImportAction";
import { useSetupCheck } from "./setup-check/useSetupCheck";
import { NotificationsAction } from "./notifications/NotificationsView";
import { useNotifications } from "./notifications/useNotifications";
import { AdminInstallationNotice } from "./recovery/InstallationIdentityNotice";
import { embeddedParent, embeddedHref } from "./routes/embedded";
import { EmbeddedScreen } from "./ui/layout/EmbeddedScreen";
import { isPublicPagePath } from "./routes/paths";
import { isSettingsDialogView, workspaceSectionId } from "./settings/sections";
import SettingsShell from "./settings/SettingsShell";
import { useSessionLanguage } from "./settings/language";
import { PublicAppearanceProvider } from "./routes/publicAppearance";
import { trustCenterSiteSlug } from "./trust-center/public/embedded";
import { PublicTrustCenterShell } from "./trust-center/public/PublicTrustCenterShell";
import { PublicTrustCenterSkeleton } from "./trust-center/public/PublicTrustCenterSkeleton";
import { createWorkspaceRouter, useRouteSessionAccess } from "./routes/router";
import { ViewUnavailable, WorkspaceRouteOutlet } from "./routes/WorkspaceRouteOutlet";
import { ShellActionsContext, useWorkspaceRoute, WorkspaceSessionProvider } from "./routes/workspaceRouteContext";
import { CREATE_CONTROL_REQUIRES, meets, reachesSection } from "./workspace-session/capabilities";
import { isReadyWorkspaceState, isRoleRestricted } from "./workspace-session/selectors";
import { WorkspaceEntryPending, WorkspacePending } from "./WorkspaceFeedback";
import WorkspaceNotFound from "./WorkspaceNotFound";
import { CheckTimestamp } from "./WorkspaceOverview";
import WorkspaceShell, { views, WorkspaceShellPending } from "./WorkspaceShell";
import { rememberSignedIn, signedInHint } from "./workspace-session/sessionHint";
import type { WorkspaceView } from "./workspace-session/types";
import WorkspaceSignIn from "./WorkspaceSignIn";
import { Notice } from "./ui/states";

const FirstSignIn = lazy(() => import("./onboarding/FirstSignIn"));

function WorkspaceApp({
  appearanceMenu,
}: {
  appearanceMenu: ReactNode;
}) {
  const { t: controls } = useTranslation("controls-frameworks");
  const session = useWorkspaceRoute();
  const { t } = useTranslation("shell-home");
  const narrow = useIsNarrow();
  const {
    search,
    view,
    notFound,
    evidenceDocuments,
    shellView,
    checkView,
    protectedView,
    roleRestricted,
    needsStartRedirect,
    startView,
    state,
    access,
    overview,
    sessionResolved,
    publicDemo,
    sessionKey,
    signOutState,
    verifyingNavigation,
    hideProtectedContent,
    arrivalBack,
    refresh,
    signedIn,
    navigate,
    onAccessChange,
  } = session;
  useRouteSessionAccess(access);
  // Remembered for the next full load's first paint only (`EntryPending`).
  const signedOut = sessionResolved && !access && state.kind === "sign_in";
  const accessRole = access?.role;
  useEffect(() => {
    if (accessRole) rememberSignedIn(accessRole === "operator" ? "operator" : "member");
    else if (signedOut) rememberSignedIn(undefined);
  }, [accessRole, signedOut]);
  useQuerySessionScope(sessionKey, onAccessChange);
  useSessionActivity(!!access && !publicDemo && access.workspaceId !== "demo", sessionKey);
  useSessionLanguage(publicDemo ? "demo" : access, sessionResolved && state.kind !== "loading");
  // A screen that owns its page header says so once it renders; while its code loads or after that load failed, the shell's stays.
  const [screenOwnsHeader, setScreenOwnsHeader] = useState(false);
  const refusedConnector = useRefusedForRole(notFound ? "" : view, access);
  const [memberAddRequested, setMemberAddRequested] = useState(false);
  const onMemberAddHandled = useCallback(() => setMemberAddRequested(false), []);
  // An add request belongs to the members view and the session it was raised in.
  useEffect(() => {
    if (notFound || view !== "members") setMemberAddRequested(false);
  }, [notFound, view]);
  useEffect(() => {
    setMemberAddRequested(false);
  }, [sessionKey]);
  const [apiTokenCreateRequest, setApiTokenCreateRequest] = useState(0);
  const [apiTokenCreateReady, setApiTokenCreateReady] = useState(false);
  const [controlCreateRequested, setControlCreateRequested] = useState(false);
  const onControlCreateHandled = useCallback(() => setControlCreateRequested(false), []);
  // A create request belongs to the controls catalogue it was raised on.
  useEffect(() => {
    if (notFound || view !== "controls" || parseControlsRoute(search).kind !== "catalogue") {
      setControlCreateRequested(false);
    }
  }, [notFound, view, search]);
  useEffect(() => {
    setControlCreateRequested(false);
  }, [sessionKey]);
  const [engagementCreateRequested, setEngagementCreateRequested] = useState(false);
  const onEngagementCreateHandled = useCallback(() => setEngagementCreateRequested(false), []);
  // A create request belongs to the engagements view it was raised on.
  useEffect(() => {
    if (notFound || view !== "engagements") setEngagementCreateRequested(false);
  }, [notFound, view]);
  const [packImportRequested, setPackImportRequested] = useState(false);
  const onPackImportHandled = useCallback(() => setPackImportRequested(false), []);
  const [starterRequested, setStarterRequested] = useState(false);
  const onStarterHandled = useCallback(() => setStarterRequested(false), []);
  // Header requests on Frameworks belong to the frameworks catalogue they were raised on.
  useEffect(() => {
    if (notFound || view !== "frameworks" || new URLSearchParams(search).has("pack")) {
      setPackImportRequested(false);
      setStarterRequested(false);
    }
  }, [notFound, view, search]);
  useEffect(() => {
    setPackImportRequested(false);
    setStarterRequested(false);
  }, [sessionKey]);
  const [googleHeaderAction, setGoogleHeaderAction] = useState<ReactNode>(null);
  const [googleCloudHeaderAction, setGoogleCloudHeaderAction] = useState<ReactNode>(null);
  const [slackHeaderAction, setSlackHeaderAction] = useState<ReactNode>(null);
  const [emailDomainsHeaderAction, setEmailDomainsHeaderAction] = useState<ReactNode>(null);
  const [awsHeaderAction, setAwsHeaderAction] = useState<ReactNode>(null);
  const [oktaHeaderAction, setOktaHeaderAction] = useState<ReactNode>(null);
  const [ripplingHeaderAction, setRipplingHeaderAction] = useState<ReactNode>(null);

  const setupCheck = useSetupCheck(
    !notFound && view === "setup-check" && workspaceSectionId(search) === "server-health"
      && access?.role === "operator" && !roleRestricted ? access : undefined,
    sessionKey,
    onAccessChange,
  );
  const notifications = useNotifications(
    !notFound && view === "notifications" && access?.role === "operator" && !roleRestricted
      && reachesSection(access, "notificationChannels") ? access : undefined,
    sessionKey,
    onAccessChange,
  );
  const shellActions = {
    memberAddRequested,
    onMemberAddHandled,
    apiTokenCreateRequest,
    onApiTokenCreateReady: setApiTokenCreateReady,
    controlCreateRequested,
    onControlCreateHandled,
    engagementCreateRequested,
    onEngagementCreateHandled,
    packImportRequested,
    onPackImportHandled,
    starterRequested,
    onStarterHandled,
    setupCheck,
    notifications,
    onGoogleHeaderAction: setGoogleHeaderAction,
    onGoogleCloudHeaderAction: setGoogleCloudHeaderAction,
    onSlackHeaderAction: setSlackHeaderAction,
    onEmailDomainsHeaderAction: setEmailDomainsHeaderAction,
    onAwsHeaderAction: setAwsHeaderAction,
    onOktaHeaderAction: setOktaHeaderAction,
    onRipplingHeaderAction: setRipplingHeaderAction,
    onOwnPageHeader: setScreenOwnsHeader,
  };

  const routeSearch = new URL(session.locationHref, window.location.origin).search;
  const parent = embeddedParent(access, routeSearch);
  // A framed document must never replace an expired session with the ordinary sign-in form.
  if (window.parent !== window && new URLSearchParams(routeSearch).get("embed") === "1" && !access) return null;
  if ((!sessionResolved || (protectedView && state.kind === "loading")) && !access) {
    return <EntryPending view={notFound ? undefined : view} />;
  }
  if (protectedView && state.kind === "sign_in") {
    return <WorkspaceSignIn view={view} notFound={notFound} onSuccess={signedIn} appearanceMenu={appearanceMenu} />;
  }
  const documentsAvailable = access?.role === "operator" && access.workspaceId !== "demo"
    && reachesSection(access, "evidenceDocuments");
  let content: ReactNode;
  let screenHeader = false;
  if (needsStartRedirect && startView) {
    content = <WorkspacePending view={startView} />;
  } else if (protectedView && state.kind === "loading") {
    // The role may change with this read: a view is denied only once the session has answered.
    content = <WorkspacePending view={notFound ? undefined : view} />;
  } else if (publicDemo && !notFound && view === "settings") {
    // Only the browser-local Account pane is public. All workspace routes keep their session gate.
    content = <SettingsShell view="settings"><WorkspaceRouteOutlet view="settings" /></SettingsShell>;
  } else if (protectedView && state.kind === "denied") {
    content = (
      <Page type="register">
        <PageFailure
          kind="denied"
          headingLevel={2}
          title={checkView ? t("states.evidenceAccessUnavailable") : t("states.workspaceAccessUnavailable")}
          description={(
            <>
              {checkView
                ? t("states.checksDenied")
                : t("states.areaDenied")} {t(state.publicDemo ? "states.demo" : "states.access")}
              {(notFound || view !== "overview") && <> <BackLink href={views.overview.href} label={t("states.backToOverview")} /></>}
            </>
          )}
        />
      </Page>
    );
  } else if (protectedView && state.kind === "error") {
    const errorTitle = checkView ? t("states.couldNotLoadEvidence") : t("states.couldNotVerifyWorkspaceSession");
    content = (
      <Page type="register" tabs={!notFound && view === "evidence" && documentsAvailable ? <EvidenceSections current="checks" /> : undefined}>
        <ContentStack as="section" aria-label={errorTitle}>
          <PageFailure
            kind="load"
            headingLevel={2}
            title={errorTitle}
            description={checkView
              ? t("states.theChecksCouldNotBeRetrieved")
              : t("states.yourWorkspaceSessionCouldNotBe")}
            onRetry={refresh}
          />
        </ContentStack>
      </Page>
    );
  } else if (roleRestricted && access) {
    content = <ViewUnavailable access={access} view={view} refused={refusedConnector} />;
  } else if (protectedView && hideProtectedContent) {
    content = <WorkspacePending view={notFound ? undefined : view} />;
  } else if (notFound) {
    content = <WorkspaceNotFound access={access} />;
    screenHeader = true;
  } else {
    content = <WorkspaceRouteOutlet view={view} />;
    screenHeader = screenOwnsHeader && (
      (!verifyingNavigation && (
        (view === "vendors" && (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo")
        || (view === "internal-audits" && (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo")
        || (view === "access-reviews" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "questionnaires" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "trends" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "soc2-documents" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "changes" && (access?.role === "operator" || access?.role === "participant" || access?.role === "reviewer") && access.workspaceId !== "demo")
        || (view === "incidents" && (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo")
        || ((view === "controls" || view === "policies") && access?.role === "operator")
        || (view === "applicability-statements" && access?.role === "operator")
        || view === "governance"
        || (view === "risk-register" && access?.role === "operator")
        || (view === "people" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "frameworks" && access?.role === "operator")
        || (view === "tests" && (access?.role === "operator" || access?.role === "reviewer"))
        || (view === "findings" && (access?.role === "operator" || access?.role === "tester"))
        || (view === "github" && access?.role === "operator")
        || (view === "migrations" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "cookie-banner" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "processing-activities" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "dpias" && access && !isRoleRestricted(access, view))
        || (view === "transfer-assessments" && access && !isRoleRestricted(access, view))
        || (view === "data-subject-requests" && (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo")
        || (view === "vulnerabilities" && (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo")
        || (view === "prowler-scans" && access?.role === "operator" && access.workspaceId !== "demo")
        || (view === "evidence-retention" && access?.role === "operator" && access.workspaceId !== "demo")
      ))
      || (view === "engagements" && (access?.role === "operator" || access?.role === "reviewer"))
    );
  }

  // Settings is a dialog over the page the person was on: its sections, and the pending frame while one loads, open in it.
  const settingsDialogView = !notFound && access && !publicDemo && !needsStartRedirect && !roleRestricted
    && !(protectedView && (state.kind === "denied" || state.kind === "error"))
    && isSettingsDialogView(view)
    ? view
    : undefined;
  if (settingsDialogView) {
    content = <SettingsShell view={settingsDialogView}>{content}</SettingsShell>;
  }

  const shellBanners = (
    <>
      {signOutState.error && (
        <Notice status="error" title={signOutState.error} />
      )}
      {!parent && <ExampleRoleNotice />}
      {!parent && access && access.workspaceId !== "demo" && !notFound && !needsStartRedirect && !roleRestricted
        && !verifyingNavigation && !hideProtectedContent
        && !(protectedView && (state.kind === "loading" || state.kind === "denied" || state.kind === "error"))
        && reachesSection(access, "installationIdentity") && (
        <AdminInstallationNotice
          access={access}
          collectionPause={overview?.collectionPause}
          showLoadFailure={view === "setup-check"}
          onAccessChange={onAccessChange}
        />
      )}
      {protectedView && isReadyWorkspaceState(state) && state.stale && !verifyingNavigation && !hideProtectedContent && (
        <ContentStack as="section" aria-label={t("states.workspaceRefreshStatus")}>
          <PageFailure
            kind="refresh"
            title={t("states.workspaceDataCouldNotBeRefreshed")}
            description={<>{t("states.loaded")} <CheckTimestamp value={state.loadedAt} />.</>}
            onRetry={refresh}
          />
        </ContentStack>
      )}
    </>
  );

  if (parent) {
    if (!embeddedHref(session.locationHref)) return null;
    return (
      <EmbeddedScreen parent={parent} href={session.locationHref} banners={shellBanners}>
        <ShellActionsContext.Provider value={shellActions}>{content}</ShellActionsContext.Provider>
      </EmbeddedScreen>
    );
  }

  // The first sign-in flow takes the whole window over Home: the shell comes back when it closes.
  if (access && view === "overview" && !notFound && !needsStartRedirect && !roleRestricted && !verifyingNavigation
    && !hideProtectedContent && isReadyWorkspaceState(state) && asksForSetup(search) && guidesFirstRun(access)) {
    return (
      <Suspense fallback={<WorkspaceEntryPending />}>
        <FirstSignIn key={`first-sign-in:${sessionKey}`} access={access} onNavigate={navigate}
          onClose={() => session.onNavigateSearch("", { replace: true })} />
      </Suspense>
    );
  }

  return (
    <WorkspaceShell
      view={notFound ? undefined : shellView}
      access={access}
      onSignOut={() => void signOutState.signOut()}
      signOutBusy={signOutState.busy}
      onNavigate={navigate}
      arrivalBack={notFound || roleRestricted ? undefined : arrivalBack}
      hasOwnHeader={screenHeader}
      banners={shellBanners}
      actions={notFound ? undefined : access?.role === "operator" && view === "google-workspace" && !roleRestricted && !verifyingNavigation ? (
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
      ) : access?.role === "operator" && view === "rippling" && !roleRestricted && !verifyingNavigation ? (
        ripplingHeaderAction
      ) : access?.role === "operator" && view === "controls" && parseControlsRoute(search).kind === "catalogue"
        && meets(access, CREATE_CONTROL_REQUIRES) && !roleRestricted && !verifyingNavigation ? (
        <Button data-create-action="true" data-command-id="create-control" id={NEW_CONTROL_BUTTON_ID} label={controls("newControl")} variant="primary"
          onClick={() => setControlCreateRequested(true)} />
      ) : access?.role === "operator" && view === "members" && !roleRestricted && !verifyingNavigation ? (
        <Button data-create-action="true" data-command-id="create-member" id={ADD_MEMBER_BUTTON_ID} label={t("states.addMember")} variant="primary" onClick={() => setMemberAddRequested(true)} />
      ) : access?.role === "operator" && view === "api-tokens" && !roleRestricted && !verifyingNavigation ? (
        <Button data-create-action="true" id={CREATE_API_TOKEN_BUTTON_ID} label={t("states.createAPIToken")} variant="primary" isDisabled={!apiTokenCreateReady}
          onClick={() => setApiTokenCreateRequest((count) => count + 1)} />
      ) : access?.role === "operator" && view === "engagements" && !roleRestricted && !verifyingNavigation ? (
        <Button data-create-action="true" data-command-id="create-engagement" id={CREATE_ENGAGEMENT_BUTTON_ID} label={t("states.newEngagement")} variant="primary"
          onClick={() => setEngagementCreateRequested(true)} />
      ) : access?.role === "operator" && view === "notifications" && !verifyingNavigation && !roleRestricted
        && reachesSection(access, "notificationChannels") ? (
        <NotificationsAction controller={notifications} />
      ) : evidenceDocuments && access?.role === "operator" && reachesSection(access, "evidenceDocuments") && !roleRestricted && !hideProtectedContent ? (
        <UploadDocumentAction />
      ) : access?.role === "operator" && view === "frameworks" && !roleRestricted && !verifyingNavigation && !hideProtectedContent
        ? frameworkHeaderAction(search, {
          onImportPack: () => setPackImportRequested(true),
          onAddStarter: () => setStarterRequested(true),
          narrow,
        })
        : undefined}
    >
      <ShellActionsContext.Provider value={shellActions}>{content}</ShellActionsContext.Provider>
    </WorkspaceShell>
  );
}

/**
 * Mounts one stable `<LayerProvider>` inside `<NavigationRoot>` and attaches the single workspace
 * bubble-phase `document` click listener while the workspace shell is active. Astryx layers
 * (`Drawer`, `Dialog`, `MobileNav`, `ToastViewport`) stop React-tree click bubbling via
 * `layerClickBoundary()` without calling native `stopPropagation()`, so internal links inside
 * pages and portalled peeks/drawers/menus/toasts all route once through `document`, preserving
 * SPA navigation and `ocArrivalOrigin`. `<NavigationLinkProvider>` adds only `MobileNav` drawer
 * dismissal after the document listener handles an unhandled in-app link click inside `MobileNav`.
 */
/**
 * The first paint, while the session is read. A browser that was signed in last time gets the workspace's frame with
 * the page's companion skeleton, where the shell draws them once the session answers; any other gets the quiet canvas,
 * so a visitor who will meet the sign-in never sees a workspace frame first. A Settings section opens in a dialog over
 * Home, so its frame stays empty until the session says which.
 */
function EntryPending({ view }: { view?: WorkspaceView }) {
  const record = useRouterState({
    select: (router) => /\/\$[^/]+$/.test(router.matches[router.matches.length - 1]?.routeId ?? ""),
  });
  const hint = signedInHint();
  if (!hint) return <WorkspaceEntryPending />;
  return (
    <WorkspaceShellPending view={isSettingsDialogView(view) ? undefined : view} record={record} isOperator={hint === "operator"}>
      {isSettingsDialogView(view) ? null : <WorkspacePending view={view} record={record} />}
    </WorkspaceShellPending>
  );
}

function WorkspaceNavigationLayer({
  appearanceMenu,
}: {
  appearanceMenu: ReactNode;
}) {
  const { i18n } = useTranslation("shell-home");
  const { access, protectedView, sessionResolved, state, navigate } = useWorkspaceRoute();
  const isEntryPending = (!sessionResolved || (protectedView && state.kind === "loading")) && !access;
  const isSignIn = !isEntryPending && protectedView && state.kind === "sign_in";
  const navigationActive = !isEntryPending && !isSignIn;

  useEffect(() => {
    if (!navigationActive) return;
    const handleDocumentClick = (event: globalThis.MouseEvent) => {
      navigate(event);
    };
    document.addEventListener("click", handleDocumentClick);
    return () => document.removeEventListener("click", handleDocumentClick);
  }, [navigate, navigationActive]);

  return (
    <NavigationRoot>
      <NavigationLinkProvider>
        {/* LayerProvider renders the toast viewport alongside the workspace shell. */}
        <InternationalizationProvider locale={i18n.language === "tr" ? "tr-TR" : "en"} messages={{ "tr-TR": turkish }}>
          <LayerProvider>
            <WorkspaceApp appearanceMenu={appearanceMenu} />
          </LayerProvider>
        </InternationalizationProvider>
      </NavigationLinkProvider>
    </NavigationRoot>
  );
}

function WorkspaceRoot() {
  const { appearance, setAppearance, theme } = useAppearance();
  const appearanceMenu = <AppearanceMenu appearance={appearance} onChange={setAppearance} />;
  const isPublicTrustCenter = useRouterState({
    select: (state) => isPublicPagePath(state.location.pathname),
  });
  if (isPublicTrustCenter) {
    return (
      <Theme theme={theme} mode={appearance.mode}>
        <LayerProvider>
          <PublicAppearanceProvider menu={appearanceMenu}>
            <Outlet />
          </PublicAppearanceProvider>
        </LayerProvider>
      </Theme>
    );
  }
  return (
    <WorkspaceSessionProvider>
      <WorkspaceAppearance appearanceMenu={appearanceMenu} theme={theme} mode={appearance.mode} />
    </WorkspaceSessionProvider>
  );
}

function WorkspaceAppearance({ appearanceMenu, theme, mode }: {
  appearanceMenu: ReactNode;
  theme: ReturnType<typeof useAppearance>["theme"];
  mode: ReturnType<typeof useAppearance>["appearance"]["mode"];
}) {
  const { access } = useWorkspaceRoute();
  const brand = useQuery(workspaceBrandQuery(access));
  const current = access && access.workspaceId !== "demo" ? brand.data : undefined;
  const productName = current?.productName;
  useEffect(() => {
    if (!productName || window.parent === window) return;
    const previous = document.title;
    document.title = productName;
    return () => { document.title = previous; };
  }, [productName]);
  return (
    <Theme theme={workspaceTheme(current?.brandAccent) ?? theme} mode={mode}>
      <ProductNameContext.Provider value={current?.productName}>
        <WorkspaceNavigationLayer appearanceMenu={appearanceMenu} />
      </ProductNameContext.Provider>
    </Theme>
  );
}

const PublicTrustCenterView = lazy(() => import("./routes/screens/PublicTrustCenterScreen")
  .then((module) => ({ default: module.PublicTrustCenterView })));
const PublicTrustCenterAccessView = lazy(() => import("./routes/screens/PublicTrustCenterAccessScreen")
  .then((module) => ({ default: module.PublicTrustCenterAccessView })));

/** The token of an access link on the Trust Center site (`/access/<token>`), if this page is one. */
function siteAccessToken(): string | null {
  if (typeof window === "undefined") return null;
  const match = /^\/access\/([^/]+)\/?$/.exec(window.location.pathname);
  if (!match?.[1]) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

/**
 * The public Trust Center site (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`): one workspace's Trust Center
 * at `/`, with no router, workspace session or sign-in.
 */
function TrustCenterSiteRoot({ slug }: { slug: string }) {
  const [accessToken] = useState(siteAccessToken);
  const { appearance, setAppearance, theme } = useAppearance();
  const appearanceMenu = <AppearanceMenu appearance={appearance} onChange={setAppearance} />;
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <LayerProvider>
        <PublicAppearanceProvider menu={appearanceMenu}>
          <Suspense fallback={(
            <PublicTrustCenterShell>
              <PublicTrustCenterSkeleton />
            </PublicTrustCenterShell>
          )}
          >
            {accessToken === null
              ? <PublicTrustCenterView slug={slug} />
              : <PublicTrustCenterAccessView slug={slug} token={accessToken} trustCenterHref="/" />}
          </Suspense>
        </PublicAppearanceProvider>
      </LayerProvider>
    </Theme>
  );
}

const PublicAcknowledgement = lazy(() => import("./policy-acknowledgements/PublicAcknowledgement"));

function AcknowledgementRoot() {
  const { appearance, theme } = useAppearance();
  // Opening a second fragment in this tab must never submit it against the previous text.
  const [proof] = useState(() => {
    const [recipientId = "", token = ""] = window.location.hash.slice(1).split(".");
    return { recipientId, token };
  });
  useEffect(() => {
    const reload = () => window.location.reload();
    window.addEventListener("hashchange", reload);
    return () => window.removeEventListener("hashchange", reload);
  }, []);
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <LayerProvider>
        <Suspense fallback={null}>
          <PublicAcknowledgement proof={proof} />
        </Suspense>
      </LayerProvider>
    </Theme>
  );
}

const queryClient = createWorkspaceQueryClient();
const siteSlug = trustCenterSiteSlug();
const acknowledgement = siteSlug === null && window.location.pathname === "/acknowledge";
const router = siteSlug === null && !acknowledgement ? createWorkspaceRouter(WorkspaceRoot) : null;

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      {siteSlug !== null
        ? <TrustCenterSiteRoot slug={siteSlug} />
        : acknowledgement ? <AcknowledgementRoot /> : router && <RouterProvider router={router} />}
    </QueryClientProvider>
  );
}
