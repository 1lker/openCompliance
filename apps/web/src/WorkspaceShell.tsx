import { useQuery } from "@tanstack/react-query";
import { useId, useMemo, useState, type MouseEvent, type ReactNode } from "react";
import AboutDialog from "./about/AboutDialog";
import type { WorkspaceAccess } from "./api";
import { AppearanceMenu, AppearanceMenuItems, useAppearance } from "./appearance";
import { providerOfScreen } from "./connectors/providerDisplay";
import ExampleWorkspaceTag from "./example-roles/ExampleWorkspaceTag";
import { useExampleIdentity, useExampleRoster } from "./example-roles/useExampleRoster";
import { packKeys } from "./framework-packs/queries";
import { listPacks, type PackSummary } from "./framework-packs/transport";
import { presetLabels } from "./members/transport";
import { workspaceHref } from "./routes/paths";
import { useWorkspaceRoute } from "./routes/workspaceRouteContext";
import { sessionScopeKey } from "./shared/access";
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

function WorkspaceRailDock({
  access,
  roleLabel,
  onOpenAbout,
  onSignOut,
  signOutBusy,
}: {
  access: WorkspaceAccess;
  roleLabel: string;
  onOpenAbout: () => void;
  onSignOut: () => void;
  signOutBusy: boolean;
}) {
  const { isExampleWorkspace, displayName } = useExampleIdentity(access);
  const roles = useExampleRoster(false);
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
  onNavigate?: (event: MouseEvent) => void;
  children: ReactNode;
}) {
  const [aboutOpen, setAboutOpen] = useState(false);
  const pageHeadingId = useId();
  const { search } = useWorkspaceRoute();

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
    view === "overview"
    || view === "frameworks"
    || view === "applicability-statements"
    || testsLoadsPacks;

  // Passively observe the main framework-packs query cache so activating/deactivating GDPR,
  // UK GDPR, or KVKK in Frameworks toggles Privacy in the rail immediately with zero reload.
  const cachedPacks = useQuery<PackSummary[]>({
    queryKey: access ? packKeys.list(access) : (["shell-privacy-packs-noop"] as const),
    queryFn: ({ signal }) => (access ? listPacks(access, withRequestTimeout(signal)) : Promise.resolve([])),
    enabled: false,
  });

  // Isolated background fetch used only when neither the passive cache nor the current screen
  // reads `/api/framework-packs`; `meta.shellBackground` suppresses session expiry while letting
  // aborts and 5xx errors reject naturally instead of poisoning the 60 s cache.
  const bgPacks = useQuery<PackSummary[]>({
    queryKey: access
      ? (["shell-privacy-packs", ...sessionScopeKey(access)] as const)
      : (["shell-privacy-packs", "signed-out"] as const),
    queryFn: ({ signal }) => {
      if (!access) return Promise.resolve([]);
      return listPacks(access, withRequestTimeout(signal));
    },
    enabled: shouldCheckPrivacyPacks && !viewLoadsPacks && cachedPacks.data === undefined,
    retry: false,
    staleTime: SHELL_PACKS_STALE_TIME_MS,
    meta: { shellBackground: true },
  });

  const activePacks = cachedPacks.data ?? bgPacks.data;
  const privacyActive = Boolean(
    activePacks?.some((pack) => pack.active && PRIVACY_FRAMEWORK_IDS.has(pack.framework)),
  );

  const navGroups = access ? resolveWorkflowNavGroups(access, view, { privacyActive }) : [];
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

  const title = view === undefined ? "Page not found" : view === "github" ? "GitHub connection" : viewLabel(view, access);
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
      roleLabel={roleLabel}
      onOpenAbout={() => setAboutOpen(true)}
      onSignOut={onSignOut ?? (() => undefined)}
      signOutBusy={signOutBusy}
    />
  ) : (
    <PublicRailDock onOpenAbout={() => setAboutOpen(true)} />
  );

  return (
    <WorkspaceShellFrame
      headingHref={headingHref}
      publicLinks={publicLinks}
      navGroups={navGroups}
      pinnedFooterNav={pinnedFooterNav}
      footer={footer}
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
