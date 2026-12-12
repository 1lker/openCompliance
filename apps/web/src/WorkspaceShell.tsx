import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useMemo, useState, useSyncExternalStore, type MouseEvent, type ReactNode } from "react";
import AboutDialog from "./about/AboutDialog";
import type { WorkspaceAccess } from "./api";
import { AppearanceMenu, AppearanceMenuItems, useAppearance } from "./appearance";
import { auditsRouteShowsInnerSidebar, isAuditsView } from "./audits/AuditsShell";
import { providerDisplay, providerOfScreen } from "./connectors/providerDisplay";
import { dsrKeys, listDataSubjectRequests } from "./data-subject-requests/api";
import { EMPTY_DSR_FILTERS } from "./data-subject-requests/route";
import type { DataSubjectRequestDetailResponse, DataSubjectRequestPage } from "./data-subject-requests/types";
import ExampleWorkspaceTag from "./example-roles/ExampleWorkspaceTag";
import { useExampleIdentity, useExampleRoster, type ExampleIdentity } from "./example-roles/useExampleRoster";
import { packKeys } from "./framework-packs/queries";
import { listPacks, type PackSummary } from "./framework-packs/transport";
import { presetLabels } from "./members/transport";
import { processingActivityKeys } from "./processing-activities/queries";
import { listProcessingActivities } from "./processing-activities/transport";
import type { ProcessingActivityDetail } from "./processing-activities/types";
import { workspaceHref } from "./routes/paths";
import { useWorkspaceRoute } from "./routes/workspaceRouteContext";
import { isSettingsView, visibleSettingsSections } from "./settings/sections";
import { sameMemberScope, sessionScopeKey } from "./shared/access";
import { withRequestTimeout } from "./shared/timeouts";
import { parseTestsRoute } from "./test-catalog/route";
import { AccountMenu } from "./ui/AccountMenu";
import { useDocumentTitle } from "./ui/documentTitle";
import { ShellPageContext } from "./ui/layout/PageContext";
import { PageHostProvider, type ArrivalBackLinkData } from "./ui/layout/PageHostContext";
import { PublicRailDockSlot, SignedRailDockSlot, WorkspaceShellFrame } from "./ui/layout/WorkspaceShellFrame";
import type { MarkRef } from "./ui/marks/manifest";
import { OverlayPresence } from "./ui/overlay/OverlayPresence";
import {
  areaBreadcrumbsForView,
  PRIVACY_FRAMEWORK_IDS,
  publicViewKeys,
  resolvePinnedSettingsItem,
  resolveWorkflowNavGroups,
  roleLabels,
  startHref,
  viewIcons,
  viewLabel,
  views,
  workflowNavGroups,
  type View,
} from "./workspace-nav";
import { reachesSection } from "./workspace-session/capabilities";
import { isRoleRestricted } from "./workspace-session/selectors";

export { resolvePinnedSettingsItem, resolveWorkflowNavGroups, views, workflowNavGroups };

const SHELL_PACKS_STALE_TIME_MS = 60_000;

function readCachedPacksStatus(
  queryClient: QueryClient,
  access: WorkspaceAccess | undefined,
): "idle" | "fetching" | "success" | "error" {
  if (!access) return "idle";
  const query = queryClient.getQueryCache().find<PackSummary[]>({
    queryKey: packKeys.list(access),
    exact: true,
  });
  if (!query) return "idle";
  if (query.state.data !== undefined) return "success";
  if (query.state.fetchStatus === "fetching") return "fetching";
  if (query.state.status === "error") return "error";
  return "idle";
}

function readCachedPrivacyRecords(queryClient: QueryClient, access: WorkspaceAccess | undefined): boolean {
  if (!access) return false;
  for (const [, data] of queryClient.getQueriesData<DataSubjectRequestPage>({ queryKey: dsrKeys.lists(access) })) {
    if (data && sameMemberScope(data.access, access) && data.counts.total > 0) return true;
  }
  const dsrDetailsKey = dsrKeys.details(access);
  for (const [key, data] of queryClient.getQueriesData<DataSubjectRequestDetailResponse>({ queryKey: dsrDetailsKey })) {
    if (
      key.length === dsrDetailsKey.length + 1
      && data
      && sameMemberScope(data.access, access)
      && Boolean(data.request?.id)
    ) {
      return true;
    }
  }
  for (const [, data] of queryClient.getQueriesData<{
    pages?: readonly { items: readonly unknown[] }[];
  }>({ queryKey: processingActivityKeys.lists(access) })) {
    if (data?.pages?.some((page) => page.items.length > 0)) return true;
  }
  if (queryClient.getQueryData<boolean>(processingActivityKeys.retiredPresence(access)) === true) {
    return true;
  }
  const activityDetailsKey = processingActivityKeys.details(access);
  for (const [key, data] of queryClient.getQueriesData<ProcessingActivityDetail>({ queryKey: activityDetailsKey })) {
    if (key.length === activityDetailsKey.length + 1 && Boolean(data?.activity?.id)) {
      return true;
    }
  }
  const lastGood = queryClient.getQueryData<{
    items?: readonly unknown[];
    summary?: { totalActive?: number } | null;
  }>(processingActivityKeys.lastGood(access));
  return (lastGood?.summary?.totalActive ?? 0) > 0 || (lastGood?.items?.length ?? 0) > 0;
}

/** Rail facts this device last saw for one member, so a full load draws the rail it settles on before the reads answer. */
type RememberedRail = {
  /** The Privacy item showed once the framework packs and privacy records were read. */
  privacy?: boolean;
  /** The account row as the example roster settled it. */
  account?: { isExampleWorkspace: boolean; displayName: string | null };
};

function railMemoryKey(access: WorkspaceAccess) {
  return `open-compliance.rail:${sessionScopeKey(access).join("|")}`;
}

function readRememberedRail(access: WorkspaceAccess): RememberedRail {
  try {
    const value: unknown = JSON.parse(window.localStorage.getItem(railMemoryKey(access)) ?? "{}");
    if (typeof value !== "object" || value === null) return {};
    const { privacy, account } = value as Record<string, unknown>;
    const remembered: RememberedRail = {};
    if (typeof privacy === "boolean") remembered.privacy = privacy;
    if (typeof account === "object" && account !== null) {
      const { isExampleWorkspace, displayName } = account as Record<string, unknown>;
      if (typeof isExampleWorkspace === "boolean" && (displayName === null || typeof displayName === "string")) {
        remembered.account = { isExampleWorkspace, displayName };
      }
    }
    return remembered;
  } catch {
    return {};
  }
}

function rememberRail(access: WorkspaceAccess, change: RememberedRail) {
  try {
    window.localStorage.setItem(railMemoryKey(access), JSON.stringify({ ...readRememberedRail(access), ...change }));
  } catch {
    // Without storage, the rail waits for the reads on every full load.
  }
}

function WorkspaceRailDock({
  access,
  identity,
  rememberedAccount,
  roleLabel,
  onOpenAbout,
  onSignOut,
  signOutBusy,
}: {
  access: WorkspaceAccess;
  identity: ExampleIdentity;
  rememberedAccount?: RememberedRail["account"];
  roleLabel: string;
  onOpenAbout: () => void;
  onSignOut: () => void;
  signOutBusy: boolean;
}) {
  const roles = useExampleRoster(false);
  // Until the roster answers, the row keeps the shape this device last saw, so Settings above it does not move.
  const { isExampleWorkspace, displayName } = identity.settled
    ? identity
    : rememberedAccount ?? identity;
  const { appearance, setAppearance } = useAppearance();
  const person = displayName ? { id: access.memberId, displayName } : null;
  const switchRole =
    isExampleWorkspace && roles.state.kind === "ready" && roles.state.roster.workspaceId === access.workspaceId
      ? {
          currentId: access.memberId,
          options: roles.state.roster.members.map((member) => ({
            id: member.memberId,
            displayName: member.displayName,
            roleLabel: roleLabels[member.role],
          })),
          pending: roles.pendingMemberId !== null,
          onSelect: (memberId: string) => {
            if (roles.state.kind !== "ready") return;
            const member = roles.state.roster.members.find((candidate) => candidate.memberId === memberId);
            if (member && member.memberId !== access.memberId) roles.switchTo(member);
          },
        }
      : undefined;

  return (
    <SignedRailDockSlot
      renderAccountMenu={({ compactRail, isInDrawer }) => (
        <AccountMenu
          person={person}
          role={roleLabel}
          isExampleWorkspace={isExampleWorkspace}
          workspaceTag={isExampleWorkspace ? <ExampleWorkspaceTag /> : undefined}
          layout={compactRail ? "collapsed" : "rail"}
          submenuPresentation={isInDrawer ? "drill-in" : "adaptive"}
          switchRole={switchRole}
          appearanceContent={<AppearanceMenuItems appearance={appearance} onChange={setAppearance} />}
          onAbout={onOpenAbout}
          onSignOut={onSignOut}
          signOutBusy={signOutBusy}
        />
      )}
    />
  );
}

/** The dock of the read-only shell no one is signed in to: Appearance and About, no identity and no Sign out. */
function PublicRailDock({ onOpenAbout }: { onOpenAbout: () => void }) {
  const { appearance, setAppearance } = useAppearance();
  return (
    <PublicRailDockSlot
      onOpenAbout={onOpenAbout}
      renderAppearance={({ compactRail }) => compactRail ? (
        <AppearanceMenu
          appearance={appearance}
          onChange={setAppearance}
          alignment="start"
          placement="end"
          isIconOnly
        />
      ) : (
        <AppearanceMenu
          appearance={appearance}
          onChange={setAppearance}
          alignment="start"
          placement="above"
          dockAction
          showIcon
        />
      )}
    />
  );
}

export default function WorkspaceShell({
  view,
  access,
  onSignOut,
  signOutBusy = false,
  actions,
  description,
  banners,
  arrivalBack,
  hasOwnHeader = false,
  screenMounted = true,
  onNavigate,
  children,
}: {
  view?: View;
  access?: WorkspaceAccess;
  onSignOut?: () => void;
  signOutBusy?: boolean;
  actions?: ReactNode;
  description?: string;
  /** Shell-level notices rendered inside the active `Page`'s content, right after the page header. */
  banners?: ReactNode;
  /** Cross-area arrival back link supplied by workspace navigation ("Why am I here", IAN-601). */
  arrivalBack?: ArrivalBackLinkData;
  /** The content renders its own PageHeader, as a record detail does with the record's name as its title. */
  hasOwnHeader?: boolean;
  /** False when `App` renders a fallback (loading, denied, error, not-found) instead of the route screen. */
  screenMounted?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  children: ReactNode;
}) {
  const [aboutOpen, setAboutOpen] = useState(false);
  const pageHeadingId = useId();
  const { search } = useWorkspaceRoute();
  const identity = useExampleIdentity(access);
  const rememberedRail = access ? readRememberedRail(access) : {};

  useEffect(() => {
    if (access && identity.settled && access.role !== "participant") {
      rememberRail(access, {
        account: { isExampleWorkspace: identity.isExampleWorkspace, displayName: identity.displayName },
      });
    }
  }, [access, identity.settled, identity.isExampleWorkspace, identity.displayName]);

  const shouldCheckPrivacyPacks = Boolean(
    access
    && access.role === "operator"
    && access.workspaceId !== "demo"
    && reachesSection(access, "frameworkCounts")
    && !isRoleRestricted(access, "privacy"),
  );

  // Only `/tests` (`catalog`) and `/tests?rule=<id>` (`record`) call `useActiveFrameworks`;
  // `/tests?custom=<id>` (`custom`) does not, so the shell keeps its background read there.
  const testsLoadsPacks =
    view === "tests"
    && !isRoleRestricted(access, "tests")
    && parseTestsRoute(search).kind !== "custom";
  const viewLoadsPacks =
    screenMounted
    && (view === "overview"
      || view === "frameworks"
      || view === "applicability-statements"
      || testsLoadsPacks);

  const queryClient = useQueryClient();
  const subscribeToQueryCache = useCallback(
    (onStoreChange: () => void) => queryClient.getQueryCache().subscribe(() => onStoreChange()),
    [queryClient],
  );

  // Passively observe the main framework-packs query cache directly via QueryCache so
  // activating/deactivating GDPR, UK GDPR, or KVKK toggles Privacy immediately without
  // creating a disabled observer that `removeQueries({ type: "inactive" })` can orphan.
  const cachedPacksData = useSyncExternalStore(
    subscribeToQueryCache,
    () => (access ? queryClient.getQueryData<PackSummary[]>(packKeys.list(access)) : undefined),
    () => undefined,
  );
  const cachedPacksStatus = useSyncExternalStore(
    subscribeToQueryCache,
    () => readCachedPacksStatus(queryClient, access),
    () => "idle" as const,
  );

  // Isolated background fetch used only when neither the passive cache nor the current screen
  // reads `/api/framework-packs`; `meta.shellBackground` suppresses session expiry while letting
  // aborts and 5xx errors reject naturally instead of poisoning the 60 s cache.
  const bgPacksEnabled = shouldCheckPrivacyPacks && !viewLoadsPacks && cachedPacksData === undefined;
  const bgPacks = useQuery<PackSummary[]>({
    queryKey: access
      ? (["shell-privacy-packs", ...sessionScopeKey(access)] as const)
      : (["shell-privacy-packs", "signed-out"] as const),
    queryFn: ({ signal }) => {
      if (!access) return Promise.resolve([]);
      return listPacks(access, withRequestTimeout(signal));
    },
    enabled: bgPacksEnabled,
    retry: false,
    staleTime: SHELL_PACKS_STALE_TIME_MS,
    meta: { shellBackground: true },
  });

  const activePacks = cachedPacksData ?? bgPacks.data;
  const privacyActive = Boolean(
    activePacks?.some((pack) => pack.active && PRIVACY_FRAMEWORK_IDS.has(pack.framework)),
  );
  const packsSettled = Boolean(
    activePacks !== undefined
    || (cachedPacksStatus !== "fetching"
      && !bgPacks.isFetching
      && (bgPacksEnabled ? bgPacks.isError : cachedPacksStatus === "error")),
  );

  const cachedHasPrivacyRecords = useSyncExternalStore(
    subscribeToQueryCache,
    () => readCachedPrivacyRecords(queryClient, access),
    () => false,
  );

  const isPrivacyViewActive =
    view === "privacy"
    || view === "data-subject-requests"
    || view === "processing-activities";

  const bgPrivacyRecordsEnabled = Boolean(
    shouldCheckPrivacyPacks
    && packsSettled
    && !privacyActive
    && !isPrivacyViewActive
    && !cachedHasPrivacyRecords,
  );

  const bgPrivacyRecords = useQuery<boolean>({
    queryKey: access
      ? (["shell-privacy-records", ...sessionScopeKey(access)] as const)
      : (["shell-privacy-records", "signed-out"] as const),
    queryFn: async ({ signal }) => {
      if (!access) return false;
      const canReadDsrs = !isRoleRestricted(access, "data-subject-requests");
      const canReadActivities = !isRoleRestricted(access, "processing-activities");
      let dsrSucceeded = !canReadDsrs;
      if (canReadDsrs) {
        let page: DataSubjectRequestPage | null = null;
        try {
          page = await listDataSubjectRequests(EMPTY_DSR_FILTERS, null, signal);
        } catch (error) {
          if (signal.aborted) throw error;
        }
        if (page) {
          if (!sameMemberScope(page.access, access)) {
            throw new Error("Data subject request scope mismatch");
          }
          dsrSucceeded = true;
          if (page.counts.total > 0) return true;
        }
      }
      if (canReadActivities) {
        const page = await listProcessingActivities(access, { status: "all" }, null, signal);
        if (page.summary.totalActive > 0 || page.activities.length > 0) return true;
      }
      if (!dsrSucceeded) throw new Error("Could not check data subject request records");
      return false;
    },
    enabled: bgPrivacyRecordsEnabled,
    retry: false,
    staleTime: (query) => (query.state.data === true ? Infinity : SHELL_PACKS_STALE_TIME_MS),
    refetchOnWindowFocus: (query) => query.state.data !== true,
    meta: { shellBackground: true },
  });

  const hasPrivacyRecords = cachedHasPrivacyRecords || bgPrivacyRecords.data === true;
  // Whether Privacy belongs in the rail is known once a privacy framework or record is found, or once the packs and the
  // records read both came back without one. Until then the rail keeps what this device last saw for the member.
  const privacyShown = privacyActive || hasPrivacyRecords;
  const privacyKnown = privacyShown || (activePacks !== undefined && bgPrivacyRecords.data === false);
  useEffect(() => {
    if (access && shouldCheckPrivacyPacks && privacyKnown) rememberRail(access, { privacy: privacyShown });
  }, [access, shouldCheckPrivacyPacks, privacyKnown, privacyShown]);
  const rememberedPrivacy = Boolean(
    access && shouldCheckPrivacyPacks && !privacyKnown && rememberedRail.privacy,
  );
  // On a fresh device (nothing remembered yet), hold the rail links and account dock behind a single
  // skeleton until the privacy and example-roster reads settle, so the first visit paints once without shifting.
  const privacyGateNeeded = shouldCheckPrivacyPacks && !isPrivacyViewActive;
  const privacySettled =
    !privacyGateNeeded
    || privacyShown
    || (packsSettled && (!bgPrivacyRecordsEnabled || bgPrivacyRecords.data !== undefined || bgPrivacyRecords.isError));
  const railPending = Boolean(
    access
    && (
      (privacyGateNeeded && rememberedRail.privacy === undefined && !privacySettled)
      || (rememberedRail.account === undefined && !identity.settled)
    ),
  );
  const navGroups = access
    ? resolveWorkflowNavGroups(access, view, { privacyActive: privacyActive || rememberedPrivacy, hasPrivacyRecords })
    : [];
  const pinnedFooterNav = access ? resolvePinnedSettingsItem(access, view) : undefined;
  const publicLinks = !access ? publicViewKeys.map((key) => ({
    key,
    label: views[key].label,
    href: views[key].href,
    icon: viewIcons[key],
    isSelected: view === key,
  })) : undefined;
  const roleLabel = access
    ? (access.role === "operator" && access.presets?.length
      ? presetLabels(access.presets)
      : roleLabels[access.role])
    : undefined;
  const headingHref = access ? startHref(access) : "/";

  const title = view === undefined ? "Page not found" : view === "github" ? providerDisplay.github.label : viewLabel(view, access);
  useDocumentTitle(title);

  const provider = view === undefined ? undefined : providerOfScreen(workspaceHref(view));
  const mark: MarkRef | undefined = provider
    ? { kind: "connector", id: provider }
    : view === "prowler-scans"
      ? { kind: "scanner", id: "prowler" }
      : undefined;

  const areaBreadcrumbs = useMemo(() => areaBreadcrumbsForView(view, access), [view, access]);

  const footer = access && roleLabel ? (
    <WorkspaceRailDock
      access={access}
      identity={identity}
      rememberedAccount={rememberedRail.account}
      roleLabel={roleLabel}
      onOpenAbout={() => setAboutOpen(true)}
      onSignOut={onSignOut ?? (() => undefined)}
      signOutBusy={signOutBusy}
    />
  ) : (
    <PublicRailDock onOpenAbout={() => setAboutOpen(true)} />
  );

  // Predict inner-sidebar routes synchronously on render 1 so SideNav mounts already collapsed
  // across cold loads, `/settings` redirects, and `/audits` -> engagement detail loads instead of
  // animating closed over freshly rendered page content.
  const expectInnerSidebar = Boolean(
    access
    && view
    && (
      ((view === "settings" || (isSettingsView(view) && !isRoleRestricted(access, view)))
        && visibleSettingsSections(access).length > 1)
      || (isAuditsView(view) && auditsRouteShowsInnerSidebar(view, search, access))
    ),
  );

  return (
    <WorkspaceShellFrame
      headingHref={headingHref}
      publicLinks={publicLinks}
      navGroups={navGroups}
      pinnedFooterNav={pinnedFooterNav}
      footer={footer}
      railPending={railPending}
      expectInnerSidebar={expectInnerSidebar}
      onNavigate={onNavigate}
      overlays={(
        <OverlayPresence value={aboutOpen}>
          <AboutDialog onClose={() => setAboutOpen(false)} />
        </OverlayPresence>
      )}
    >
      <ShellPageContext.Provider
        value={{
          header: hasOwnHeader ? undefined : { title, headingId: pageHeadingId, mark, description, actions },
          banners,
        }}
      >
        <PageHostProvider areaBreadcrumbs={areaBreadcrumbs} arrivalBack={arrivalBack}>
          {children}
        </PageHostProvider>
      </ShellPageContext.Provider>
    </WorkspaceShellFrame>
  );
}
