import { i18n } from "./i18n";
import { useTranslation } from "react-i18next";
import { useCreateCommands } from "./command-search/createCommands";
import { usePageCommands } from "./command-search/pageCommands";
import { useCommandRecords } from "./command-search/recordSearch";
import { notifyManager, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useContext, useEffect, useId, useMemo, useState, useSyncExternalStore, type MouseEvent, type ReactNode } from "react";
import AboutDialog from "./about/AboutDialog";
import ChangelogDialog from "./about/ChangelogDialog";
import { highlightsFor, seesReleaseNotes } from "./about/highlights";
import { newerReleaseQuery } from "./about/releaseUpdate";
import type { WorkspaceAccess } from "./api";
import FeedbackDialog from "./feedback/FeedbackDialog";
import { feedbackDestinationQuery } from "./feedback/destination";
import { AppearanceDialogHost, AppearanceMenu, AppearanceMenuItems, useAppearance, useAppearanceCommands } from "./appearance";
import { auditsAreaTitle, isAuditsView, resolveActiveSectionId, sectionLabel } from "./audits/sections";
import { providerDisplay, providerOfScreen } from "./connectors/providerDisplay";
import { connectorsAreaTitle, isConnectorAreaView } from "./connectors/sections";
import { dsrKeys, listDataSubjectRequests } from "./data-subject-requests/api";
import { EMPTY_DSR_FILTERS } from "./data-subject-requests/route";
import type { DataSubjectRequestDetailResponse, DataSubjectRequestPage } from "./data-subject-requests/types";
import ExampleWorkspaceTag from "./example-roles/ExampleWorkspaceTag";
import { useExampleIdentity, useExampleRoster, type ExampleIdentity } from "./example-roles/useExampleRoster";
import { notePacksNavigation, usePackActivation } from "./framework-packs/queries";
import { useInboxUnread } from "./inbox/useInboxUnread";
import { isPrivacyView, privacyAreaTitle } from "./privacy/PrivacyShell";
import { processingActivityKeys } from "./processing-activities/queries";
import { listProcessingActivities } from "./processing-activities/transport";
import type { ProcessingActivityDetail } from "./processing-activities/types";
import { viewPaths, workspaceHref } from "./routes/paths";
import { useWorkspaceRoute } from "./routes/workspaceRouteContext";
import { logoSource, tabIconSource, workspaceBrandQuery } from "./settings/workspaceBrand";
import { sameMemberScope, sessionScopeKey } from "./shared/access";
import { AccountMenu, type AccountMenuProps } from "./ui/AccountMenu";
import { followRailHref, type ShellCommand } from "./ui/CommandMenu";
import { DOCS_SITE_URL } from "./ui/GuideLinks";
import { ProductNameContext, useDocumentTitle } from "./ui/documentTitle";
import { WorkspaceLogoMark } from "./ui/layout/BrandMark";
import { useTabIcon } from "./ui/tabIcon";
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
  viewIcons,
  viewLabel,
  views,
  type View,
} from "./workspace-nav";
import { reachesSection } from "./workspace-session/capabilities";
import { isRoleRestricted } from "./workspace-session/selectors";
import { useSessionNames } from "./workspace-session/sessionNames";
import type { WorkspaceView } from "./workspace-session/types";
import { STALE_TIME } from "./shared/queryTiming";

const t = i18n.getFixedT(null, "shell-home");

export { resolvePinnedSettingsItem, resolveWorkflowNavGroups, views };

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
  /** The areas the workspace left out of its navigation, as the last read of its settings gave them. */
  hiddenAreas?: string[];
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
    const { privacy, account, hiddenAreas } = value as Record<string, unknown>;
    const remembered: RememberedRail = {};
    if (typeof privacy === "boolean") remembered.privacy = privacy;
    if (Array.isArray(hiddenAreas) && hiddenAreas.every((area) => typeof area === "string")) {
      remembered.hiddenAreas = hiddenAreas as string[];
    }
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
  feedback,
  onOpenChangelog,
  onOpenAbout,
  onSignOut,
  signOutBusy,
}: {
  access: WorkspaceAccess;
  identity: ExampleIdentity;
  rememberedAccount?: RememberedRail["account"];
  roleLabel: string;
  feedback: AccountMenuProps["feedback"];
  /** Opens the changelog, on one release when one is named. */
  onOpenChangelog: (release?: string) => void;
  onOpenAbout: () => void;
  onSignOut: () => void;
  signOutBusy: boolean;
}) {
  const { t } = useTranslation("shell-home");
  const roles = useExampleRoster(false);
  // Until the roster answers, the row keeps the shape this device last saw, so Settings above it does not move.
  const { isExampleWorkspace, displayName: rosterName } = identity.settled
    ? identity
    : rememberedAccount ?? identity;
  const names = useSessionNames(access);
  const { appearance, setAppearance } = useAppearance();
  const displayName = names.displayName ?? rosterName;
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
      renderAccountMenu={({ compactRail, isInDrawer, openShortcuts }) => (
        <AccountMenu
          person={person}
          role={roleLabel}
          workspace={names.workspaceName}
          isExampleWorkspace={isExampleWorkspace}
          layout={compactRail ? "collapsed" : "rail"}
          submenuPresentation={isInDrawer ? "drill-in" : "adaptive"}
          switchRole={switchRole}
          appearanceContent={<AppearanceMenuItems appearance={appearance} onChange={setAppearance} showPreviews />}
          news={seesReleaseNotes(access) ? {
            items: highlightsFor(access).map(({ id, release, day }) => ({
              id,
              label: t(`help.news.${id}`),
              day,
              onOpen: () => onOpenChangelog(release),
            })),
            onChangelog: () => onOpenChangelog(),
          } : undefined}
          onShortcuts={isInDrawer ? undefined : openShortcuts}
          onAbout={onOpenAbout}
          feedback={feedback}
          onNotifications={isRoleRestricted(access, "notifications")
            ? undefined
            : () => followRailHref(viewPaths.notifications)}
          onSignOut={onSignOut}
          signOutBusy={signOutBusy}
        />
      )}
    />
  );
}

/** The name at the top of the section panel: the workspace's own, or the product's while no administrator has named it. */
function WorkspacePanelName({ access }: { access: WorkspaceAccess }) {
  const { workspaceName } = useSessionNames(access);
  const product = useContext(ProductNameContext);
  return <>{product ?? workspaceName ?? t("nav.openCompliance")}</>;
}

/** The browser tab's icon follows the workspace's logo, at every width and whether or not the sidebar is open. */
function WorkspaceTabIcon({ access }: { access: WorkspaceAccess }) {
  const brand = useQuery({ ...workspaceBrandQuery(access), enabled: access.workspaceId !== "demo" });
  useTabIcon(brand.data ? tabIconSource(brand.data) : undefined);
  return null;
}

/** The mark beside that name: the workspace's logo once an administrator uploaded one, else the product mark. */
function WorkspacePanelMark({ access }: { access: WorkspaceAccess }) {
  const brand = useQuery({ ...workspaceBrandQuery(access), enabled: access.workspaceId !== "demo" });
  return <WorkspaceLogoMark src={brand.data ? logoSource(brand.data) : undefined} />;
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
  banners,
  arrivalBack,
  hasOwnHeader = false,
  onNavigate,
  children,
}: {
  view?: View;
  access?: WorkspaceAccess;
  onSignOut?: () => void;
  signOutBusy?: boolean;
  actions?: ReactNode;
  /** Shell-level notices rendered inside the active `Page`'s content, right after the page header. */
  banners?: ReactNode;
  /** Cross-area arrival back link supplied by workspace navigation ("Why am I here", IAN-601). */
  arrivalBack?: ArrivalBackLinkData;
  /** The content renders its own PageHeader, as a record detail does with the record's name as its title. */
  hasOwnHeader?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  children: ReactNode;
}) {
  const [aboutOpen, setAboutOpen] = useState(false);
  const [feedbackOpen, setFeedbackOpen] = useState(false);
  const [changelog, setChangelog] = useState<{ isOpen: boolean; release?: string }>({ isOpen: false });
  const feedbackDestination = useQuery(feedbackDestinationQuery(access)).data ?? undefined;
  const newerRelease = useQuery(newerReleaseQuery(access)).data ?? undefined;
  const pageHeadingId = useId();
  const { locationHref, search, publicDemo } = useWorkspaceRoute();
  notePacksNavigation(locationHref);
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

  const queryClient = useQueryClient();
  const subscribeToQueryCache = useCallback(
    (onStoreChange: () => void) => queryClient.getQueryCache().subscribe(notifyManager.batchCalls(onStoreChange)),
    [queryClient],
  );

  // Without the readiness figures, which only the framework screens show; never suppressed, so no route can stall the
  // fresh-device skeleton.
  const packs = usePackActivation(access, { enabled: shouldCheckPrivacyPacks, meta: { shellBackground: true } });

  const activePacks = packs.data;
  const privacyActive = Boolean(
    activePacks?.some((pack) => pack.active && PRIVACY_FRAMEWORK_IDS.has(pack.framework)),
  );
  const packsSettled = Boolean(activePacks !== undefined || (!packs.isFetching && packs.isError));

  const cachedHasPrivacyRecords = useSyncExternalStore(
    subscribeToQueryCache,
    () => readCachedPrivacyRecords(queryClient, access),
    () => false,
  );

  const isPrivacyViewActive =
    view === "privacy"
    || view === "data-subject-requests"
    || view === "dpias" || view === "transfer-assessments" || view === "cookie-banner" || view === "processing-activities";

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
          page = await listDataSubjectRequests(EMPTY_DSR_FILTERS, 1, signal);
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
        const page = await listProcessingActivities(access, { status: "all" }, 1, signal);
        if (page.summary.totalActive > 0 || page.activities.length > 0) return true;
      }
      if (!dsrSucceeded) throw new Error("Could not check data subject request records");
      return false;
    },
    enabled: bgPrivacyRecordsEnabled,
    retry: false,
    staleTime: (query) => (query.state.data === true ? STALE_TIME.never : STALE_TIME.standard),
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
  const inboxUnread = useInboxUnread(access, Boolean(access) && !isRoleRestricted(access!, "inbox"));
  // The areas the workspace does not use leave the rail; until its settings are read, the rail keeps what this
  // device last saw, so a full load does not draw them and take them away again.
  const areas = useQuery(workspaceBrandQuery(access));
  const readHiddenAreas = access && access.workspaceId !== "demo" ? areas.data?.hiddenAreas : undefined;
  const readHiddenAreasKey = readHiddenAreas?.join(",");
  useEffect(() => {
    if (access && readHiddenAreasKey !== undefined) {
      rememberRail(access, { hiddenAreas: readHiddenAreasKey ? readHiddenAreasKey.split(",") : [] });
    }
  }, [access, readHiddenAreasKey]);
  const hiddenAreas = readHiddenAreas ?? rememberedRail.hiddenAreas;
  const navGroups = access
    ? resolveWorkflowNavGroups(access, view, {
      search,
      privacyActive: privacyActive || rememberedPrivacy,
      hasPrivacyRecords,
      hiddenAreas,
    })
    : [];
  const inbox = access && !isRoleRestricted(access, "inbox") ? {
    key: "inbox",
    label: views.inbox.label,
    href: views.inbox.href,
    icon: viewIcons.inbox,
    isSelected: view === "inbox",
    count: inboxUnread,
  } : undefined;
  const pinnedFooterNav = publicDemo ? {
    key: "settings",
    label: views.settings.label,
    href: workspaceHref("settings", { section: "account" }),
    icon: viewIcons.settings,
    isSelected: view === "settings",
  } : access ? resolvePinnedSettingsItem(access, view) : undefined;
  const publicLinks = !access ? publicViewKeys.map((key) => ({
    key,
    label: views[key].label,
    href: views[key].href,
    icon: viewIcons[key],
    isSelected: view === key,
  })) : undefined;
  const { t } = useTranslation("shell-home");
  const roleLabel = access
    ? (access.role === "operator" && access.presets?.length
      ? [...access.presets.map((preset) => t(`roles.${preset}`)),
        ...(access.customRoleName ? [t("roles.custom", { name: access.customRoleName })] : [])].join(", ")
      : roleLabels[access.role])
    : undefined;

  // Corrective actions has an address of its own but shares its view with Internal audits, so it is named by its section.
  const correctiveActions = view === "internal-audits" && resolveActiveSectionId(view, search, access) === "corrective-actions";
  const title = view === undefined ? t("loading.pageNotFound")
    : view === "github" ? providerDisplay.github.label
      : correctiveActions ? sectionLabel("corrective-actions") : viewLabel(view, access);
  useDocumentTitle(title);
  // A page that shows its area's sections as tabs carries the area's title, so its skeleton reads the title the screen will.
  const areaTitle = isAuditsView(view)
    ? auditsAreaTitle(view, access, search, hiddenAreas)
    : isConnectorAreaView(view)
      ? connectorsAreaTitle(view, access, locationHref)
      : isPrivacyView(view)
        ? privacyAreaTitle(view, access, search, locationHref)
        : undefined;

  const provider = view === undefined ? undefined : providerOfScreen(workspaceHref(view));
  // A page titled with its area shows no mark of its own, as its screen shows none.
  const mark: MarkRef | undefined = areaTitle !== undefined
    ? undefined
    : provider
      ? { kind: "connector", id: provider }
      : view === "prowler-scans"
        ? { kind: "scanner", id: "prowler" }
        : undefined;

  const areaBreadcrumbs = areaBreadcrumbsForView(view, access, correctiveActions);
  // An area's name in a trail leads to the area's first page in the sidebar (Settings: to Settings).
  const areaHrefs: Record<string, string> = {};
  for (const group of navGroups) {
    const first = group.items[0];
    if (first && !group.isHeaderHidden) areaHrefs[group.title.trim().toLowerCase()] = first.href;
  }
  if (pinnedFooterNav) areaHrefs[t("nav.settings").trim().toLowerCase()] = pinnedFooterNav.href;
  const appearanceCommands = useAppearanceCommands();
  const commands = useMemo<readonly ShellCommand[]>(() => [
    ...appearanceCommands,
    ...(access && seesReleaseNotes(access) ? [{
      id: "help:changelog",
      label: t("help.changelog"),
      group: t("help.title"),
      keywords: [t("help.whatsNew"), t("help.fullChangelog")],
      isTypedOnly: true,
      run: () => setChangelog({ isOpen: true }),
    }] : []),
    {
      id: "help:documentation",
      label: t("help.documentation"),
      group: t("help.title"),
      keywords: ["docs", "guide"],
      isTypedOnly: true,
      run: () => window.open(DOCS_SITE_URL, "_blank", "noopener,noreferrer"),
    },
  ], [appearanceCommands, access, t]);
  const createCommands = useCreateCommands(access, hiddenAreas);
  const pageCommands = usePageCommands(access, view, search, navGroups, hiddenAreas);
  const { searchRecords, openingRecords } = useCommandRecords(access);

  const footer = access && roleLabel ? (
    <WorkspaceRailDock
      access={access}
      identity={identity}
      rememberedAccount={rememberedRail.account}
      roleLabel={roleLabel}
      feedback={feedbackDestination && (feedbackDestination.kind === "address"
        ? { address: feedbackDestination.address }
        : { onOpen: () => setFeedbackOpen(true) })}
      onOpenChangelog={(release) => setChangelog({ isOpen: true, release })}
      onOpenAbout={() => setAboutOpen(true)}
      onSignOut={onSignOut ?? (() => undefined)}
      signOutBusy={signOutBusy}
    />
  ) : (
    <PublicRailDock onOpenAbout={() => setAboutOpen(true)} />
  );

  return (
    <WorkspaceShellFrame
      commands={commands}
      createCommands={createCommands}
      pageCommands={pageCommands}
      searchRecords={access ? searchRecords : undefined}
      openingRecords={access ? openingRecords : undefined}
      publicLinks={publicLinks}
      navGroups={navGroups}
      inbox={inbox}
      pinnedFooterNav={pinnedFooterNav}
      updateNotice={newerRelease && {
        label: t("about.updateAvailable", { version: newerRelease.version }),
        description: t("about.updateAvailableHint", { version: newerRelease.version }),
        href: newerRelease.notesUrl,
      }}
      footer={footer}
      workspaceName={access ? <WorkspacePanelName access={access} /> : undefined}
      workspaceMark={access ? <WorkspacePanelMark access={access} /> : undefined}
      workspaceNote={access && (identity.settled ? identity.isExampleWorkspace : rememberedRail.account?.isExampleWorkspace)
        ? <ExampleWorkspaceTag />
        : undefined}
      railPending={railPending}
      onNavigate={onNavigate}
      overlays={(
        <>
          <OverlayPresence value={aboutOpen}>
            <AboutDialog newerRelease={newerRelease} onClose={() => setAboutOpen(false)} />
          </OverlayPresence>
          <OverlayPresence value={feedbackOpen}>
            <FeedbackDialog view={view} onClose={() => setFeedbackOpen(false)} />
          </OverlayPresence>
          <OverlayPresence value={changelog.isOpen}>
            <ChangelogDialog release={changelog.release} onClose={() => setChangelog((current) => ({ ...current, isOpen: false }))} />
          </OverlayPresence>
          {access && <AppearanceDialogHost />}
        </>
      )}
    >
      {access ? <WorkspaceTabIcon access={access} /> : null}
      <ShellPageContext.Provider
        value={{
          header: hasOwnHeader ? undefined : { title: areaTitle ?? title, headingId: pageHeadingId, mark, actions },
          banners,
        }}
      >
        <PageHostProvider areaBreadcrumbs={areaBreadcrumbs} areaHrefs={areaHrefs} arrivalBack={arrivalBack}>
          {children}
        </PageHostProvider>
      </ShellPageContext.Provider>
    </WorkspaceShellFrame>
  );
}

/**
 * The workspace's frame while the session is still being read, for a browser that was signed in last time
 * (`wasSignedIn`): the sidebar with its links as placeholders, the slim header row, and the page's own companion
 * skeleton under its title, exactly where the signed-in shell draws them a moment later. Nothing in it needs the
 * session: no link, no name, no count.
 */
export function WorkspaceShellPending({ view, record = false, isOperator = false, children }: {
  view?: WorkspaceView;
  /** The member was an operator last time: their start page is named Home. */
  isOperator?: boolean;
  /** A record's route (`/controls/12`): its skeleton draws its own header, so the frame names no page. */
  record?: boolean;
  children: ReactNode;
}) {
  const { t } = useTranslation("shell-home");
  const pageHeadingId = useId();
  const title = view === undefined || record
    ? undefined
    : view === "github" ? providerDisplay.github.label
      : view === "overview" && isOperator ? t("nav.home") : viewLabel(view, undefined);
  return (
    <WorkspaceShellFrame navGroups={[]} footer={null} railPending>
      <ShellPageContext.Provider
        value={{ header: title === undefined ? undefined : { title, headingId: pageHeadingId }, banners: undefined }}
      >
        <PageHostProvider areaBreadcrumbs={undefined} arrivalBack={undefined}>
          {children}
        </PageHostProvider>
      </ShellPageContext.Provider>
    </WorkspaceShellFrame>
  );
}
