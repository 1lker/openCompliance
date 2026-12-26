import { useNavigationShortcuts } from "./useNavigationShortcuts";
import { useTranslation } from "react-i18next";
import { AppShell } from "@astryxdesign/core/AppShell";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { MobileNav } from "@astryxdesign/core/MobileNav";
import { SideNavRenderContext } from "@astryxdesign/core/SideNav";
import { ShortcutTooltip } from "../ShortcutTooltip";
import { createContext, use, useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { HomeIcon } from "../nav-icons";
import { useIsCompact } from "../breakpoints";
import {
  CommandMenu,
  SCREEN_ACTION_PREFIX,
  followRailHref,
  ShortcutsDialog,
  useCommandMenuShortcut,
  type OpeningSection,
  type RecordCommand,
  type ShellCommand,
} from "../CommandMenu";
import { NO_SCREEN_ACTIONS, readScreenActions } from "../commandActions";
import type { NavIcon } from "../../workspace-nav";
import { goShortcut, shortcuts } from "../shortcuts";
import "../shell.css";
import { TopBarBackSlotContext, TopBarTrailSlotContext } from "./TopBarTrail";
import { AppSidebar, DockModeContext, SidebarTriggerGlyph } from "./AppSidebar";

export type ShellNavItem = {
  key: string;
  label: string;
  href: string;
  icon: NavIcon;
  isSelected: boolean;
  /** Unread items behind this place (the inbox), shown as a small count on its icon while above zero. */
  count?: number;
};

/** A newer release than the server's, for an administrator: a link to its release notes above Settings. */
export type ShellUpdateNotice = {
  /** Short, in the sidebar row: "0.1.6 is available". */
  label: string;
  /** The whole sentence, for the tooltip and assistive technology. */
  description: string;
  href: string;
};

export type ShellNavGroup = {
  id: string;
  title: string;
  isHeaderHidden?: boolean;
  items: readonly ShellNavItem[];
};

const railCollapsedKey = "open-compliance.rail-collapsed";

function readRailCollapsed(): boolean {
  try {
    return window.localStorage.getItem(railCollapsedKey) === "true";
  } catch {
    return false;
  }
}

/** Opens the list of keyboard shortcuts from the account menu, which the frame shows but does not build. */
const OpenShortcutsContext = createContext<(() => void) | undefined>(undefined);

export function SignedRailDockSlot({
  renderAccountMenu,
}: {
  renderAccountMenu: (options: { compactRail: boolean; isInDrawer: boolean; openShortcuts?: () => void }) => ReactNode;
}) {
  const mode = use(DockModeContext);
  const openShortcuts = use(OpenShortcutsContext);
  return (
    <div className="workspace-rail-dock" data-mode={mode}>
      {renderAccountMenu({ compactRail: mode === "rail", isInDrawer: mode === "drawer", openShortcuts })}
    </div>
  );
}

export function PublicRailDockSlot({
  renderAppearance,
  onOpenAbout,
}: {
  renderAppearance: (options: { compactRail: boolean }) => ReactNode;
  onOpenAbout: () => void;
}) {
  const { t } = useTranslation("shell-home");
  const mode = use(DockModeContext);
  const compactRail = mode === "rail";
  return (
    <div className="workspace-rail-dock workspace-public-dock" data-mode={mode}>
      {renderAppearance({ compactRail })}
      <Button
        label={t("shell.about")}
        variant="ghost"
        size="sm"
        isIconOnly={compactRail}
        icon={<Icon icon="info" size="sm" />}
        tooltip={compactRail ? t("shell.about") : undefined}
        onClick={onOpenAbout}
      />
    </div>
  );
}

/** How many actions the menu lists before anything is typed, the open record's first, so Go to stays in view. */
const ACTIONS_AT_REST = 6;

/**
 * Shared workspace shell frame (LAYOUT-SPEC §2 "The shell" and Q4):
 * `AppShell` keeps `contentPadding={0}` ([T:shell-side-nav:190]), shows the sidebar (`AppSidebar`) from 1024 px, moves
 * it into a sheet that slides in from the start edge below that (`breakpoint: "lg"`, Q4), and renders the active
 * route's `Page` under one slim header row (the sidebar trigger and where the page sits) with no outer wrapper.
 */
export function WorkspaceShellFrame({
  publicLinks,
  navGroups,
  pinnedFooterNav,
  updateNotice,
  inbox,
  footer,
  workspaceName: name,
  workspaceMark,
  workspaceNote,
  railPending = false,
  onNavigate,
  overlays,
  commands,
  createCommands,
  pageCommands,
  searchRecords,
  openingRecords,
  children,
}: {
  publicLinks?: readonly ShellNavItem[];
  navGroups: readonly ShellNavGroup[];
  pinnedFooterNav?: ShellNavItem;
  updateNotice?: ShellUpdateNotice;
  /** The member's inbox: a row of its own in the sidebar's Overview group, with its unread count. */
  inbox?: ShellNavItem;
  footer: ReactNode;
  /** The name at the top of the section panel: the workspace's, or the product's while the workspace has none. */
  workspaceName?: ReactNode;
  /** The mark before that name: the workspace's logo (`WorkspaceLogoMark`). Without it, the product mark. */
  workspaceMark?: ReactNode;
  /** A short line under that name, such as "Example workspace". */
  workspaceNote?: ReactNode;
  /** True on a fresh device while the rail's privacy and account gates resolve for the first time. */
  railPending?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  overlays?: ReactNode;
  /**
   * Shell commands the command menu lists after the pages (theme and the like). Given only in a shell that someone can
   * use; without it there is no command menu.
   */
  commands?: readonly ShellCommand[];
  /** What the member may create, listed after the open record's actions. */
  createCommands?: readonly ShellCommand[];
  /** The pages behind the sidebar's own, listed after them. */
  pageCommands?: readonly ShellCommand[];
  /** Finds records for the command menu's typed words; without it the menu lists pages and commands only. */
  searchRecords?: (query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
  /** The records the menu lists before anything is typed. */
  openingRecords?: () => OpeningSection[];
  children: ReactNode;
}) {
  const { t } = useTranslation("shell-home");
  const workspaceName = name ?? t("nav.openCompliance");
  const isCompact = useIsCompact();
  const [moreOpen, setMoreOpen] = useState(false);
  const [isRailCollapsed, setRailCollapsed] = useState<boolean>(() => readRailCollapsed());
  const mobileToggleRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!isCompact) setMoreOpen(false);
  }, [isCompact]);

  // The member's own toggle is the only thing that collapses the rail: no page, area or record changes its shape.
  const handleRailCollapsedChange = useCallback((nextCollapsed: boolean) => {
    setRailCollapsed(nextCollapsed);
    try {
      window.localStorage.setItem(railCollapsedKey, String(nextCollapsed));
    } catch {
      // Without storage the rail simply opens expanded on the next visit.
    }
  }, []);

  const [commandMenuOpen, setCommandMenuOpen] = useState(false);
  const hasCommandMenu = commands !== undefined && !railPending;
  const [screen, setScreen] = useState(NO_SCREEN_ACTIONS);
  const openCommandMenu = useCallback(() => {
    // Read before the menu covers the page: its actions are the ones on screen as it opens.
    setScreen(readScreenActions(t("shell.changeOwner")));
    setMoreOpen(false);
    setCommandMenuOpen(true);
  }, [t]);
  const handleCommandMenuOpenChange = useCallback((open: boolean) => {
    if (open) setMoreOpen(false);
    setCommandMenuOpen(open);
  }, []);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const openShortcuts = useCallback(() => setShortcutsOpen(true), []);
  useEffect(() => {
    if (!hasCommandMenu) {
      setCommandMenuOpen(false);
      setShortcutsOpen(false);
    }
  }, [hasCommandMenu]);

  const allCommands = useMemo<readonly ShellCommand[]>(() => {
    if (!commands) return [];
    const pages: ShellCommand[] = [
      ...(publicLinks ?? []).map((item) => ({ item, area: "" })),
      ...(inbox ? [{ item: inbox, area: "" }] : []),
      ...navGroups.flatMap((group) => group.items.map((item) => ({ item, area: group.isHeaderHidden ? "" : group.title }))),
      ...(pinnedFooterNav ? [{ item: pinnedFooterNav, area: "" }] : []),
    ].map(({ item, area }) => ({
      id: `go:${item.key}`,
      sequence: goShortcut(item.key),
      label: item.label,
      group: t("shell.goTo"),
      icon: item.icon,
      keywords: area ? [area] : [],
      hint: item.isSelected ? t("shell.currentPage") : undefined,
      run: () => followRailHref(item.href),
    }));
    const layout: ShellCommand[] = isCompact ? [] : [{
      id: "shell:rail",
      label: isRailCollapsed ? t("shell.expandSidebar") : t("shell.collapseSidebar"),
      group: t("shell.layout"),
      icon: "oc:sidebar",
      keywords: ["sidebar", "navigation", "rail"],
      run: () => handleRailCollapsedChange(!isRailCollapsed),
    }];
    const localized = commands.map((command) => command.id.startsWith("theme:") ? {
      ...command,
      label: t(`theme.${command.id.slice(6)}`),
      group: t("theme.group"),
      hint: command.hint && t("theme.current"),
    } : command);
    return [...pages, ...(pageCommands ?? []), ...localized, ...layout, {
      id: "shell:shortcuts",
      label: t("shell.keyboardShortcuts"),
      group: t("shell.layout"),
      icon: "info",
      keywords: [shortcuts["shell:shortcuts"].text],
      run: openShortcuts,
    }];
  }, [t, openShortcuts, commands, pageCommands, publicLinks, inbox, navGroups, pinnedFooterNav, isCompact, isRailCollapsed, handleRailCollapsedChange]);

  const menuCommands = useMemo<readonly ShellCommand[]>(() => [
    ...screen.actions.map((action, index) => ({
      ...action,
      id: `${SCREEN_ACTION_PREFIX}${index}`,
      group: screen.record ?? t("shell.thisPage"),
      isTypedOnly: index >= ACTIONS_AT_REST,
    })),
    // Beside an open record creating another waits for typing; on a page both lists share the places before "Go to".
    ...(createCommands ?? []).filter(({ id }) => !screen.createIds.has(id)).map((command, index) =>
      !screen.record && screen.actions.length + index < ACTIONS_AT_REST ? command : { ...command, isTypedOnly: true }),
    ...allCommands,
  ], [t, screen, createCommands, allCommands]);

  const shortcutsEnabled = hasCommandMenu && !commandMenuOpen && !shortcutsOpen;
  useCommandMenuShortcut(shortcutsEnabled, openCommandMenu, openShortcuts);
  useNavigationShortcuts(shortcutsEnabled, allCommands);

  const handleMobileNavOpenChange = useCallback((open: boolean) => {
    if (open) return;
    window.setTimeout(() => {
      if (document.activeElement === null || document.activeElement === document.body) {
        mobileToggleRef.current?.focus();
      }
    }, 280);
  }, []);

  const toggleSidebar = useCallback(() => {
    if (isCompact) setMoreOpen((open) => !open);
    else handleRailCollapsedChange(!isRailCollapsed);
  }, [isCompact, isRailCollapsed, handleRailCollapsedChange]);
  // Ctrl/⌘ B toggles the sidebar, as in the shadcn sidebar.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.repeat || event.altKey || event.shiftKey) return;
      if (event.key.toUpperCase() !== shortcuts["shell:rail"].key || !(event.metaKey || event.ctrlKey)) return;
      const target = event.target as HTMLElement | null;
      if (target?.closest("input, textarea, select, [contenteditable='true'], dialog")) return;
      event.preventDefault();
      toggleSidebar();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [toggleSidebar]);

  // The crumb names where the page sits, never the page itself (its own heading does that). The top pages (Home, My
  // work, Inbox, the public pages) sit right under the workspace, so the workspace's name stands alone: the rail's
  // "Overview" label is a group of the rail, not a place to go.
  const selectedGroup = navGroups.find((group) => group.items.some((item) => item.isSelected));
  // Trust Center shares a rail group with Audits, but it is a workspace destination of its own.
  const atTop = inbox?.isSelected || selectedGroup?.id === "primary"
    || selectedGroup?.items.some((item) => item.isSelected && item.key === "trust-center")
    || publicLinks?.some((item) => item.isSelected);
  const crumb = pinnedFooterNav?.isSelected
    ? t("nav.workspace")
    : atTop ? undefined : selectedGroup?.title;
  // Every step of the row is a way there: the workspace's name leads to the start page, the section's to its first page.
  const primaryItems = navGroups.find((group) => group.id === "primary")?.items;
  const homeHref = (primaryItems?.find((item) => item.key === "overview") ?? primaryItems?.[0] ?? publicLinks?.[0])?.href;
  const crumbHref = pinnedFooterNav?.isSelected ? pinnedFooterNav.href : selectedGroup?.items[0]?.href;

  const [trailSlot, setTrailSlot] = useState<HTMLDivElement | null>(null);
  const [backSlot, setBackSlot] = useState<HTMLDivElement | null>(null);
  const sideNav = (
    <AppSidebar
      navGroups={navGroups}
      publicLinks={publicLinks}
      inbox={inbox}
      settings={pinnedFooterNav}
      updateNotice={updateNotice}
      dock={<OpenShortcutsContext value={hasCommandMenu ? openShortcuts : undefined}>{footer}</OpenShortcutsContext>}
      workspaceName={workspaceName}
      workspaceMark={workspaceMark}
      workspaceNote={workspaceNote}
      isCollapsed={!isCompact && isRailCollapsed}
      onCollapsedChange={handleRailCollapsedChange}
      onOpenCommandMenu={hasCommandMenu ? openCommandMenu : undefined}
      onReachForCommandMenu={openingRecords}
      onNavigate={onNavigate}
      pending={railPending}
    />
  );

  return (
    <AppShell
      className="signed-workspace"
      height="fill"
      variant="elevated"
      contentPadding={0}
      data-oc-sidebar={isCompact ? "sheet" : isRailCollapsed ? "collapsed" : "expanded"}
      mobileNav={{
        breakpoint: "lg",
        hasToggle: false,
        isOpen: moreOpen,
        onOpenChange: (open: boolean) => {
          setMoreOpen(open);
          handleMobileNavOpenChange(open);
        },
        content: (
          <MobileNav
            isOpen={moreOpen}
            onOpenChange={setMoreOpen}
            side="start"
            width={288}
            label={t("shell.navigation")}
            className="oc-sb-sheet"
          >
            <SideNavRenderContext value="drawer-content">{sideNav}</SideNavRenderContext>
          </MobileNav>
        ),
      }}
      sideNav={sideNav}
    >
      <header className="oc-inset-header">
        <ShortcutTooltip
          label={isCompact ? t("shell.openNavigation") : t("shell.toggle")}
          keys={shortcuts["shell:rail"].text}
        >
          <button
            ref={mobileToggleRef}
            type="button"
            className="oc-sb-trigger"
            aria-label={t("shell.toggle")}
            aria-keyshortcuts={shortcuts["shell:rail"].aria}
            aria-expanded={isCompact ? moreOpen : !isRailCollapsed}
            onClick={toggleSidebar}
          >
            <SidebarTriggerGlyph />
          </button>
        </ShortcutTooltip>
        <span className="oc-inset-sep" aria-hidden="true" />
        {/* The way back to where the user came from (`TopBarBack`), before the workspace's name. */}
        <div ref={setBackSlot} className="oc-inset-back" />
        <nav aria-label={t("shell.locationCrumb")} className="oc-inset-crumbs" data-oc-nav="top">
          {homeHref
            ? (
              <a href={homeHref} className="oc-inset-crumb-root">
                <HomeIcon />
                <span>{workspaceName}</span>
              </a>
            )
            : <span className="oc-inset-crumb-root">{workspaceName}</span>}
          {crumb && (
            <>
              <span className="oc-inset-crumb-sep" aria-hidden="true" />
              {crumbHref
                ? <a href={crumbHref} className="oc-inset-crumb">{crumb}</a>
                : <span className="oc-inset-crumb">{crumb}</span>}
            </>
          )}
        </nav>
        {/* The page's own breadcrumb trail (`TopBarTrail`): it follows the workspace's name in place of the section's. */}
        <div ref={setTrailSlot} className="oc-inset-trail" data-oc-nav="top" />
      </header>
      <div className="oc-inset-body">
        <TopBarBackSlotContext value={backSlot}>
          <TopBarTrailSlotContext value={trailSlot}>
            {children}
          </TopBarTrailSlotContext>
        </TopBarBackSlotContext>
      </div>
      {overlays}
      {hasCommandMenu && <ShortcutsDialog commands={allCommands} isOpen={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />}
      {hasCommandMenu && (
        <CommandMenu
          commands={menuCommands}
          isOpen={commandMenuOpen}
          onOpenChange={handleCommandMenuOpenChange}
          searchRecords={searchRecords}
          openingRecords={openingRecords}
        />
      )}
    </AppShell>
  );
}
