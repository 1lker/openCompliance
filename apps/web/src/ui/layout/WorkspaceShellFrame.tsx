import { i18n } from "../../i18n";
import { formatCount } from "../format";
import { useTranslation } from "react-i18next";
import { InternationalizationProvider } from "@astryxdesign/core/i18n";
import turkish from "@astryxdesign/core/locales/tr-TR.generated.js";
import { AppShell } from "@astryxdesign/core/AppShell";
import { BottomSheet } from "@astryxdesign/core/BottomSheet";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MobileNavToggle } from "@astryxdesign/core/MobileNav";
import { SideNavRenderContext } from "@astryxdesign/core/SideNav";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { TopNav } from "@astryxdesign/core/TopNav";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { use, useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode, type RefObject } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import {
  CommandMenu,
  followRailHref,
  useCommandMenuShortcut,
  type RecordCommand,
  type ShellCommand,
} from "../CommandMenu";
import type { NavIcon } from "../../workspace-nav";
import { RailItemIcon } from "../nav-icons";
import "../shell.css";
import { WorkspaceBrandMark } from "./BrandMark";
import { buildSections, CountPill, DockModeContext, inboxLabel, TwoTierNav } from "./TwoTierNav";

const t = i18n.getFixedT(null, "shell-home");

export type ShellNavItem = {
  key: string;
  label: string;
  href: string;
  icon: NavIcon;
  isSelected: boolean;
  /** Unread items behind this place (the inbox), shown as a small count on its icon while above zero. */
  count?: number;
};

/** The inbox in the compact top bar, beside the menu button: a small count sits on the icon while anything is unread. */
function InboxTrigger({ item, onNavigate }: { item: ShellNavItem; onNavigate?: (event: MouseEvent) => void }) {
  return (
    <span className="oc-inbox-trigger" data-selected={item.isSelected ? "true" : undefined}>
      <Button
        label={inboxLabel(item.count)}
        variant="ghost"
        size="sm"
        isIconOnly
        icon={<RailItemIcon icon={item.icon} isSelected={item.isSelected} />}
        tooltip={t("nav.inbox")}
        href={item.href}
        aria-current={item.isSelected ? "page" : undefined}
        className="oc-command-trigger-icon"
        onClick={onNavigate}
      />
      <CountPill count={item.count} className="oc-inbox-count" />
    </span>
  );
}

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

export function SignedRailDockSlot({
  renderAccountMenu,
}: {
  renderAccountMenu: (options: { compactRail: boolean; isInDrawer: boolean }) => ReactNode;
}) {
  const mode = use(DockModeContext);
  return (
    <div className="workspace-rail-dock" data-mode={mode}>
      {renderAccountMenu({ compactRail: mode === "rail", isInDrawer: mode === "drawer" })}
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

/** The rail items that stay one tap away in the bottom bar below 640 px, in bar order. */
const TAB_BAR_KEYS: readonly string[] = ["inbox", "overview", "my-work"];

/**
 * Below 640 px the rail's everyday places sit in a bottom bar, and "More" opens the whole rail in a sheet.
 * An item is marked as current the way the rail marks it: the selected fill alone. "More" carries that fill
 * while the current page is one the sheet holds.
 */
function WorkspaceTabBar({
  items,
  isMoreSelected,
  isMoreOpen,
  moreButtonRef,
  onOpenMore,
  onNavigate,
}: {
  items: readonly ShellNavItem[];
  isMoreSelected: boolean;
  isMoreOpen: boolean;
  moreButtonRef: RefObject<HTMLButtonElement | null>;
  onOpenMore: () => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  return (
    <nav aria-label={t("shell.primaryNavigation")} className="workspace-tab-bar" data-oc-nav="rail">
      {items.map((item) => (
        <a
          key={item.key}
          href={item.href}
          className="workspace-tab-bar-item"
          aria-current={item.isSelected ? "page" : undefined}
          onClick={onNavigate}
        >
          <span className="oc-inbox-trigger">
            <RailItemIcon icon={item.icon} isSelected={item.isSelected} />
            {item.count !== undefined && item.count > 0 && (
              <CountPill count={item.count} className="oc-inbox-count" />
            )}
          </span>
          <Text as="span">{item.label}</Text>
          {item.count !== undefined && item.count > 0 && (
            <VisuallyHidden>{t("nav.unreadSuffix", { value: formatCount(item.count) })}</VisuallyHidden>
          )}
        </a>
      ))}
      <button
        ref={moreButtonRef}
        type="button"
        className="workspace-tab-bar-item"
        aria-haspopup="dialog"
        aria-expanded={isMoreOpen}
        data-selected={isMoreSelected ? "true" : undefined}
        onClick={(event) => {
          event.currentTarget.focus();
          onOpenMore();
        }}
      >
        <span className="oc-inbox-trigger"><RailItemIcon icon="menu" isSelected={isMoreSelected} /></span>
        <Text as="span">{t("shell.more")}</Text>
      </button>
    </nav>
  );
}

/** The whole navigation (search, the section tabs and their pages, Settings and the account row) in a bottom sheet, as the drawer holds it from 640 px. */
function WorkspaceMoreSheet({
  isOpen,
  onOpenChange,
  finalFocusRef,
  children,
}: {
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  finalFocusRef: RefObject<HTMLButtonElement | null>;
  children: ReactNode;
}) {
  return (
    <BottomSheet
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      finalFocusRef={finalFocusRef}
      label={t("shell.navigation")}
      padding={0}
      height="tall"
    >
      <nav aria-label={t("shell.navigation")} className="workspace-more-sheet">
        <SideNavRenderContext value="drawer-content">{children}</SideNavRenderContext>
      </nav>
    </BottomSheet>
  );
}

/**
 * Shared workspace shell frame (LAYOUT-SPEC §2 "The shell" and Q4):
 * `AppShell` keeps `contentPadding={0}` ([T:shell-side-nav:190]), shows the two-tier navigation (`TwoTierNav`: the icon
 * rail and its section panel) from 1024 px, moves it into the drawer below that (`breakpoint: "lg"`, Q4) and into the
 * bottom bar's More sheet below 640 px, and renders the active route's `Page` directly with no outer wrapper.
 */
export function WorkspaceShellFrame({
  headingHref,
  publicLinks,
  navGroups,
  pinnedFooterNav,
  inbox,
  footer,
  workspaceName,
  workspaceNote,
  railPending = false,
  onNavigate,
  overlays,
  commands,
  searchRecords,
  children,
}: {
  headingHref: string;
  publicLinks?: readonly ShellNavItem[];
  navGroups: readonly ShellNavGroup[];
  pinnedFooterNav?: ShellNavItem;
  /**
   * The member's inbox: an icon of its own in the rail under Home (with its unread count), beside the menu button in the
   * compact top bar, and first in the narrow bottom bar.
   */
  inbox?: ShellNavItem;
  footer: ReactNode;
  /** The name at the top of the section panel: the workspace's, or the product's while the workspace has none. */
  workspaceName?: ReactNode;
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
  /** Finds records for the command menu's typed words; without it the menu lists pages and commands only. */
  searchRecords?: (query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
  children: ReactNode;
}) {
  const { t, i18n } = useTranslation("shell-home");
  const isCompact = useIsCompact();
  const isNarrow = useIsNarrow();
  const [moreOpen, setMoreOpen] = useState(false);
  const [isRailCollapsed, setRailCollapsed] = useState<boolean>(() => readRailCollapsed());
  const toggleFocusPendingRef = useRef(false);
  const mobileToggleRef = useRef<HTMLButtonElement>(null);
  const moreButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!isNarrow) setMoreOpen(false);
  }, [isNarrow]);

  // The member's own toggle is the only thing that collapses the rail: no page, area or record changes its shape.
  const handleRailCollapsedChange = useCallback((nextCollapsed: boolean) => {
    setRailCollapsed(nextCollapsed);
    try {
      window.localStorage.setItem(railCollapsedKey, String(nextCollapsed));
    } catch {
      // Without storage the rail simply opens expanded on the next visit.
    }
  }, []);

  const selectedKey =
    pinnedFooterNav?.isSelected
      ? pinnedFooterNav.key
      : publicLinks?.find((item) => item.isSelected)?.key
        ?? navGroups.flatMap((group) => group.items).find((item) => item.isSelected)?.key;

  const [commandMenuOpen, setCommandMenuOpen] = useState(false);
  const hasCommandMenu = commands !== undefined && !railPending;
  const openCommandMenu = useCallback(() => {
    setMoreOpen(false);
    setCommandMenuOpen(true);
  }, []);
  const handleCommandMenuOpenChange = useCallback((open: boolean) => {
    if (open) setMoreOpen(false);
    setCommandMenuOpen(open);
  }, []);
  useCommandMenuShortcut(hasCommandMenu && !commandMenuOpen, openCommandMenu);
  useEffect(() => {
    if (!hasCommandMenu) setCommandMenuOpen(false);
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
      run: () => {
        // The Search button the palette hands focus back to changes place with the rail, so focus follows the toggle.
        toggleFocusPendingRef.current = true;
        handleRailCollapsedChange(!isRailCollapsed);
      },
    }];
    const localized = commands.map((command) => command.id.startsWith("theme:") ? {
      ...command,
      label: t(`theme.${command.id.slice(6)}`),
      group: t("theme.group"),
      hint: command.hint && t("theme.current"),
    } : command);
    return [...pages, ...localized, ...layout];
  }, [t, commands, publicLinks, inbox, navGroups, pinnedFooterNav, isCompact, isRailCollapsed, handleRailCollapsedChange]);

  const allNavItems = [...(publicLinks ?? []), ...(inbox ? [inbox] : []), ...navGroups.flatMap((group) => group.items)];
  const tabBarItems = TAB_BAR_KEYS.flatMap((key) => allNavItems.filter((item) => item.key === key));
  const isMoreSelected = selectedKey !== undefined && !tabBarItems.some((item) => item.key === selectedKey);

  const handleMobileNavOpenChange = useCallback((open: boolean) => {
    if (open) return;
    window.setTimeout(() => {
      if (document.activeElement === null || document.activeElement === document.body) {
        mobileToggleRef.current?.focus();
      }
    }, 280);
  }, []);

  const sections = useMemo(() => buildSections(navGroups, publicLinks), [navGroups, publicLinks]);
  const sideNav = (
    <TwoTierNav
      sections={sections}
      headingHref={headingHref}
      inbox={inbox}
      settings={pinnedFooterNav}
      dock={footer}
      workspaceName={workspaceName ?? t("nav.openCompliance")}
      workspaceNote={workspaceNote}
      isCollapsed={!isCompact && isRailCollapsed}
      onCollapsedChange={handleRailCollapsedChange}
      toggleFocusPendingRef={toggleFocusPendingRef}
      onOpenCommandMenu={hasCommandMenu ? openCommandMenu : undefined}
      onNavigate={onNavigate}
      pending={railPending}
    />
  );

  const compactTopNav = isCompact ? (
    <TopNav
      className="workspace-compact-topbar"
      heading={(
        <HStack gap={2} vAlign="center" className="workspace-compact-heading">
          <WorkspaceBrandMark />
          <Text as="span" type="label" weight="semibold" className="workspace-compact-app">
            {t("nav.openCompliance")}
          </Text>
        </HStack>
      )}
      endContent={isNarrow ? undefined : (
        <HStack gap={1} wrap="wrap" justify="end" vAlign="center" className="workspace-top-actions">
          {inbox && <InboxTrigger item={inbox} onNavigate={onNavigate} />}
          <Tooltip content={t("shell.openNavigation")} placement="below">
            <MobileNavToggle
              ref={mobileToggleRef}
              onClick={(event) => {
                event.currentTarget.focus();
              }}
            />
          </Tooltip>
        </HStack>
      )}
    />
  ) : undefined;

  return (
    <InternationalizationProvider locale={i18n.language === "tr" ? "tr-TR" : "en"} messages={{ "tr-TR": turkish }}>
      <AppShell
        className="signed-workspace"
        height="fill"
        variant="elevated"
        contentPadding={0}
        data-oc-tab-bar={isNarrow ? "true" : undefined}
        mobileNav={isNarrow ? {
          breakpoint: "lg",
          hasToggle: false,
          isOpen: moreOpen,
          onOpenChange: setMoreOpen,
          content: (
            <>
              <WorkspaceTabBar
                items={tabBarItems}
                isMoreSelected={isMoreSelected}
                isMoreOpen={moreOpen}
                moreButtonRef={moreButtonRef}
                onOpenMore={() => setMoreOpen(true)}
                onNavigate={onNavigate}
              />
              <WorkspaceMoreSheet isOpen={moreOpen} onOpenChange={setMoreOpen} finalFocusRef={moreButtonRef}>
                {sideNav}
              </WorkspaceMoreSheet>
            </>
          ),
        } : { breakpoint: "lg", hasToggle: false, onOpenChange: handleMobileNavOpenChange }}
        sideNav={sideNav}
        topNav={compactTopNav}
      >
        {children}
        {overlays}
        {hasCommandMenu && (
          <CommandMenu
            commands={allCommands}
            isOpen={commandMenuOpen}
            onOpenChange={handleCommandMenuOpenChange}
            searchRecords={searchRecords}
          />
        )}
      </AppShell>
    </InternationalizationProvider>
  );
}
