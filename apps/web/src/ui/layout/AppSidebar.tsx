import { formatCount } from "../format";
import { useTranslation } from "react-i18next";
import { useAppShellMobile } from "@astryxdesign/core/AppShell";
import { DropdownMenu, DropdownMenuDivider, DropdownMenuGroup, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { useSideNavRenderMode } from "@astryxdesign/core/SideNav";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import {
  Archive,
  Check,
  ChevronRight,
  ChevronsUpDown,
  CircleArrowUp,
  CircleCheck,
  FileSearch,
  House,
  Inbox,
  PanelLeft,
  Search,
  Settings,
  ShieldCheck,
  X,
  type LucideIcon,
} from "lucide-react";
import { createContext, useEffect, useId, useRef, useState, type MouseEvent, type ReactNode, type SVGProps } from "react";
import { ShortcutTooltip } from "../ShortcutTooltip";
import { goShortcut, shortcuts } from "../shortcuts";
import { WorkspaceBrandMark } from "./BrandMark";
import type { ShellNavGroup, ShellNavItem, ShellUpdateNotice } from "./WorkspaceShellFrame";

/** Where the account dock renders: the icon column (avatar only), the open sidebar or the sheet (a full row). */
export const DockModeContext = createContext<"rail" | "drawer" | "sidebar">("rail");

/** The inbox's name with its unread count, as a screen reader hears it. */
function useInboxLabel(count: number | undefined): string {
  const { t } = useTranslation("shell-home");
  return count !== undefined && count > 0 ? t("nav.unread", { value: formatCount(count) }) : t("nav.inbox");
}

/** One 16 px lucide glyph, as the shadcn sidebar draws its icons. */
function Glyph({ icon: IconComponent }: { icon: LucideIcon }) {
  return <IconComponent className="oc-sb-icon" size={16} strokeWidth={1.75} aria-hidden="true" />;
}

const TOP_ICONS: Record<string, LucideIcon> = {
  overview: House,
  "my-work": CircleCheck,
  inbox: Inbox,
  settings: Settings,
};

const SECTION_ICONS: Record<string, LucideIcon> = {
  evidence: Archive,
  program: ShieldCheck,
  audits: FileSearch,
};

/** The sidebar's toggle glyph (shadcn's `SidebarTrigger`). */
export function SidebarTriggerGlyph() {
  return <PanelLeft size={16} strokeWidth={1.75} aria-hidden="true" />;
}

function SettingsMenuIcon(props: SVGProps<SVGSVGElement>) {
  return <Settings size="1em" aria-hidden="true" {...props} />;
}

function PanelMenuIcon(props: SVGProps<SVGSVGElement>) {
  return <PanelLeft size="1em" aria-hidden="true" {...props} />;
}

/** `SidebarMenuBadge`: a plain tabular number at the row's end, no pill. */
function MenuBadge({ count }: { count?: number }) {
  if (!count || count <= 0) return null;
  return <span className="oc-sb-badge" aria-hidden="true">{count > 999 ? "999+" : formatCount(count)}</span>;
}

/** A top-level page row (`SidebarMenuButton` as a link). */
function MenuLink({
  item,
  icon,
  label,
  collapsed,
  onNavigate,
}: {
  item: ShellNavItem;
  icon: LucideIcon;
  label?: string;
  collapsed: boolean;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const hasCount = item.count !== undefined && item.count > 0;
  const link = (
    <a
      href={item.href}
      className="oc-sb-btn"
      aria-label={label ?? (collapsed ? item.label : undefined)}
      aria-current={item.isSelected ? "page" : undefined}
      data-active={item.isSelected ? "true" : undefined}
      onClick={onNavigate}
    >
      <Glyph icon={icon} />
      <span className="oc-sb-body">
        <span className="oc-sb-label">{item.label}</span>
        <MenuBadge count={item.count} />
      </span>
      {hasCount && <span className="oc-sb-dot" aria-hidden="true" />}
    </a>
  );
  return (
    <li className="oc-sb-item">
      <ShortcutTooltip label={label ?? item.label} keys={goShortcut(item.key)} placement="end">{link}</ShortcutTooltip>
    </li>
  );
}

/**
 * A newer release: its release notes open in a new tab. The row reads like the menu links beside it, with the
 * accent on its icon; as icons, the tooltip carries the sentence.
 */
function UpdateLink({ notice, collapsed }: { notice: ShellUpdateNotice; collapsed: boolean }) {
  return (
    <li className="oc-sb-item">
      <Tooltip content={notice.description} placement="end" isEnabled={collapsed}>
        <a
          href={notice.href}
          className="oc-sb-btn oc-sb-update"
          target="_blank"
          rel="noopener noreferrer"
          aria-label={notice.description}
        >
          <Glyph icon={CircleArrowUp} />
          <span className="oc-sb-body">
            <span className="oc-sb-label">{notice.label}</span>
          </span>
        </a>
      </Tooltip>
    </li>
  );
}

/**
 * A section. Open, it is a `Collapsible`: icon, name and a chevron that turns when its pages show in the
 * `SidebarMenuSub` below. As icons, the same button opens the section's pages as a menu beside it. One element serves
 * both, so collapsing the sidebar moves the row instead of replacing it.
 */
function Section({
  group,
  collapsed,
  isOpen,
  onToggle,
  onNavigate,
}: {
  group: ShellNavGroup;
  collapsed: boolean;
  isOpen: boolean;
  onToggle: () => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const subId = useId();
  const [menuOpen, setMenuOpen] = useState(false);
  // The menu belongs to the icon column: a sidebar opened under it closes it for good.
  if (!collapsed && menuOpen) setMenuOpen(false);
  const holdsCurrent = group.items.some((item) => item.isSelected);
  const showsSub = isOpen && !collapsed;
  const sectionRef = useRef<HTMLLIElement>(null);
  const openedByHand = useRef(false);
  // Opened near the foot of a full sidebar, the pages would unfold below its edge and the press would seem to do nothing.
  useEffect(() => {
    const section = sectionRef.current;
    if (!showsSub || !section || !openedByHand.current) return;
    openedByHand.current = false;
    let current = true;
    void Promise.allSettled(section.getAnimations({ subtree: true }).map((animation) => animation.finished)).then(() => {
      if (current) section.scrollIntoView({ block: "nearest" });
    });
    return () => { current = false; };
  }, [showsSub]);
  return (
    <li ref={sectionRef} className="oc-sb-item" data-open={showsSub ? "true" : undefined}>
      <DropdownMenu
        placement="end"
        alignment="start"
        menuWidth={208}
        menuMaxHeight={520}
        isMenuOpen={collapsed && menuOpen}
        onOpenChange={(open) => setMenuOpen(collapsed && open)}
        aria-label={group.title}
        data-oc-nav="rail"
        className="oc-section-flyout"
        renderTrigger={(triggerProps) => (
          <Tooltip content={group.title} placement="end" isEnabled={collapsed && !menuOpen}>
            <button
              type="button"
              className="oc-sb-btn"
              // Closed over the current page, the section itself carries the mark so the member still sees where they are.
              data-active={holdsCurrent && !showsSub ? "true" : undefined}
              {...(collapsed
                ? { ...triggerProps, "aria-label": group.title }
                : { ref: triggerProps.ref, id: triggerProps.id, "aria-expanded": isOpen, "aria-controls": subId, onClick: () => { openedByHand.current = !isOpen; onToggle(); } })}
            >
              <Glyph icon={SECTION_ICONS[group.id] ?? FileSearch} />
              <span className="oc-sb-body">
                <span className="oc-sb-label">{group.title}</span>
                <ChevronRight className="oc-sb-chevron" size={16} strokeWidth={1.75} aria-hidden="true" />
              </span>
            </button>
          </Tooltip>
        )}
      >
        {collapsed && (
          <DropdownMenuGroup title={group.title}>
            {group.items.map((item) => (
              <ShortcutTooltip key={item.key} label={item.label} keys={goShortcut(item.key)} placement="end">
                <DropdownMenuItem
                  href={item.href}
                  label={item.label}
                  aria-current={item.isSelected ? "page" : undefined}
                  className="oc-flyout-item"
                  onClick={onNavigate}
                />
              </ShortcutTooltip>
            ))}
          </DropdownMenuGroup>
        )}
      </DropdownMenu>
      <div className="oc-sb-collapse" id={subId}>
        <div className="oc-sb-collapse-inner">
          <ul className="oc-sb-sub" aria-label={group.title}>
            {group.items.map((item) => (
              <li key={item.key}>
                <ShortcutTooltip label={item.label} keys={goShortcut(item.key)} placement="end">
                  <a
                    href={item.href}
                    className="oc-sb-sub-btn"
                    aria-current={item.isSelected ? "page" : undefined}
                    onClick={onNavigate}
                  >
                    <span>{item.label}</span>
                  </a>
                </ShortcutTooltip>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </li>
  );
}

/** `TeamSwitcher`: the brand mark, the workspace's name over one short line, and the chevrons that say it opens. */
function TeamSwitcher({
  workspaceName,
  workspaceMark,
  workspaceNote,
  settings,
  collapsed,
  inDrawer,
  onToggleCollapsed,
  onNavigate,
}: {
  workspaceName: ReactNode;
  workspaceMark: ReactNode;
  workspaceNote?: ReactNode;
  settings?: ShellNavItem;
  collapsed: boolean;
  inDrawer: boolean;
  onToggleCollapsed?: () => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const { t } = useTranslation("shell-home");
  const [isOpen, setOpen] = useState(false);
  return (
    <DropdownMenu
      placement={inDrawer ? "below" : "end"}
      alignment="start"
      menuWidth={224}
      isMenuOpen={isOpen}
      onOpenChange={setOpen}
      aria-label={t("nav.workspace")}
      data-oc-nav="rail"
      className="oc-sb-team-menu"
      // While its name and note show, they are the button's name (a voice command says what it reads); as a mark alone it is "Workspace".
      renderTrigger={(triggerProps) => (
        <button type="button" className="oc-sb-btn oc-sb-btn-lg" aria-label={collapsed ? t("nav.workspace") : undefined} {...triggerProps}>
          {workspaceMark}
          <span className="oc-sb-body">
            <span className="oc-sb-lg-text">
              <span className="oc-sb-lg-name">{workspaceName}</span>
              <span className="oc-sb-lg-note">{workspaceNote ?? t("nav.workspace")}</span>
            </span>
            <ChevronsUpDown className="oc-sb-updown" size={16} strokeWidth={1.75} aria-hidden="true" />
          </span>
        </button>
      )}
    >
      <DropdownMenuGroup title={t("nav.workspace")}>
        <DropdownMenuItem
          label={workspaceName}
          icon={<span className="oc-sb-team-mark">{workspaceMark}</span>}
          endContent={<Check size={16} strokeWidth={1.75} aria-hidden="true" />}
          aria-current="true"
          onClick={() => setOpen(false)}
        />
      </DropdownMenuGroup>
      {(settings || onToggleCollapsed) && <DropdownMenuDivider />}
      {settings && (
        <DropdownMenuItem href={settings.href} label={t("shell.settings")} icon={SettingsMenuIcon} onClick={onNavigate} />
      )}
      {onToggleCollapsed && !inDrawer && (
        <DropdownMenuItem
          label={collapsed ? t("shell.expandSidebar") : t("shell.collapseSidebar")}
          icon={PanelMenuIcon}
          endContent={<kbd className="oc-sb-kbd">{shortcuts["shell:rail"].text}</kbd>}
          onClick={onToggleCollapsed}
        />
      )}
    </DropdownMenu>
  );
}

function Skeleton() {
  return (
    <div className="oc-sb-skeleton oc-skeleton-pulse" aria-hidden="true">
      {[0, 1, 2, 3, 4, 5].map((n) => <span key={n} />)}
    </div>
  );
}

/**
 * The app's one sidebar, after shadcn/ui's Sidebar blocks 07 and 08 (variant "inset", collapsible to icons): a team
 * switcher and Search in the header, an "Overview" group of plain rows, a "Workspace" group whose sections open their
 * pages in an indented sub list, and Settings over the account row at the foot. Below 1024 px the same sidebar is the
 * content of a sheet that slides in from the start edge.
 */
export function AppSidebar({
  navGroups,
  publicLinks,
  inbox,
  settings,
  updateNotice,
  dock,
  workspaceName,
  workspaceMark,
  workspaceNote,
  isCollapsed,
  onCollapsedChange,
  onOpenCommandMenu,
  onReachForCommandMenu,
  onNavigate,
  pending,
}: {
  navGroups: readonly ShellNavGroup[];
  publicLinks?: readonly ShellNavItem[];
  inbox?: ShellNavItem;
  settings?: ShellNavItem;
  updateNotice?: ShellUpdateNotice;
  dock: ReactNode;
  workspaceName: ReactNode;
  /** The mark before the name: the workspace's logo. Without it, the product mark. */
  workspaceMark?: ReactNode;
  workspaceNote?: ReactNode;
  isCollapsed: boolean;
  onCollapsedChange: (collapsed: boolean) => void;
  onOpenCommandMenu?: () => void;
  /** Runs as the pointer or the focus comes to the search button, so what the menu opens with is on its way early. */
  onReachForCommandMenu?: () => void;
  onNavigate?: (event: MouseEvent) => void;
  pending?: boolean;
}) {
  const { t } = useTranslation("shell-home");
  const inboxText = useInboxLabel(inbox?.count);
  const renderMode = useSideNavRenderMode();
  const inDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  const collapsed = isCollapsed && !inDrawer;
  const { closeMobileNav } = useAppShellMobile();
  // In the sheet a chosen page closes it; a modified click opens the page elsewhere and leaves the sheet open.
  const follow = (event: MouseEvent) => {
    onNavigate?.(event);
    if (!inDrawer) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
    closeMobileNav();
  };
  const openSearch = onOpenCommandMenu && (() => {
    if (inDrawer) closeMobileNav();
    onOpenCommandMenu();
  });

  const primary = navGroups.find((group) => group.id === "primary");
  const order = ["overview", "my-work"];
  const overviewItems = [
    ...(publicLinks ?? []),
    ...[...(primary?.items ?? [])].sort((a, b) => order.indexOf(a.key) - order.indexOf(b.key)),
  ];
  const sections = navGroups.filter((group) => group.id !== "primary" && group.items.length > 0);
  const routeSection = sections.find((group) => group.items.some((item) => item.isSelected))?.id;
  // The section of the current page is open; any other only while the member opened it by hand.
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  const isSectionOpen = (id: string) => toggled[id] ?? id === routeSection;

  return (
    <nav
      aria-label={t("shell.workspaceNavigation")}
      className="oc-sb"
      data-oc-nav="rail"
      data-pending={pending ? "true" : undefined}
      data-state={collapsed ? "collapsed" : "expanded"}
      data-in-sheet={inDrawer ? "true" : undefined}
    >
      <div className="oc-sb-header">
        <div className="oc-sb-header-row">
          <TeamSwitcher
            workspaceName={workspaceName}
            workspaceMark={workspaceMark ?? <WorkspaceBrandMark />}
            workspaceNote={workspaceNote}
            settings={settings}
            collapsed={collapsed}
            inDrawer={inDrawer}
            onToggleCollapsed={() => onCollapsedChange(!isCollapsed)}
            onNavigate={follow}
          />
          {inDrawer && (
            <button type="button" className="oc-sb-close" aria-label={t("shell.closeNav")} onClick={closeMobileNav}>
              <X size={16} strokeWidth={1.75} aria-hidden="true" />
            </button>
          )}
        </div>
        {openSearch && (
          <ShortcutTooltip label={t("shell.search")} keys={shortcuts.search.text} placement="end">
            <button
              type="button"
              className="oc-sb-search"
              onClick={openSearch}
              onPointerEnter={onReachForCommandMenu}
              onFocus={onReachForCommandMenu}
              aria-keyshortcuts={shortcuts.search.aria}
            >
              <Glyph icon={Search} />
              <span className="oc-sb-body">
                <span className="oc-sb-search-label">{t("shell.search")}</span>
                <kbd className="oc-command-shortcut oc-sb-kbd" aria-hidden="true">{shortcuts.search.text}</kbd>
              </span>
            </button>
          </ShortcutTooltip>
        )}
      </div>

      <div className="oc-sb-content">
        {pending ? <Skeleton /> : (
          <>
            {(overviewItems.length > 0 || inbox) && (
              <div className="oc-sb-group" role="group" aria-labelledby="oc-sb-group-overview">
                <div className="oc-sb-group-label" id="oc-sb-group-overview">{t("nav.overview")}</div>
                <ul className="oc-sb-menu">
                  {overviewItems.map((item) => (
                    <MenuLink
                      key={item.key}
                      item={item}
                      icon={TOP_ICONS[item.key] ?? House}
                      collapsed={collapsed}
                      onNavigate={follow}
                    />
                  ))}
                  {inbox && (
                    <MenuLink item={inbox} icon={Inbox} label={inboxText} collapsed={collapsed} onNavigate={follow} />
                  )}
                </ul>
              </div>
            )}
            {sections.length > 0 && (
              <div className="oc-sb-group" role="group" aria-labelledby="oc-sb-group-workspace">
                <div className="oc-sb-group-label" id="oc-sb-group-workspace">{t("nav.workspace")}</div>
                <ul className="oc-sb-menu">
                  {sections.map((group) => (
                    <Section
                      key={group.id}
                      group={group}
                      collapsed={collapsed}
                      isOpen={isSectionOpen(group.id)}
                      onToggle={() => setToggled((current) => ({ ...current, [group.id]: !isSectionOpen(group.id) }))}
                      onNavigate={follow}
                    />
                  ))}
                </ul>
              </div>
            )}
          </>
        )}
      </div>

      <div className="oc-sb-footer">
        {(updateNotice || settings) && (
          <ul className="oc-sb-menu">
            {updateNotice && <UpdateLink notice={updateNotice} collapsed={collapsed} />}
            {settings && <MenuLink item={settings} icon={Settings} collapsed={collapsed} onNavigate={follow} />}
          </ul>
        )}
        <div className="oc-sb-user">
          {pending ? (
            <span className="oc-sb-user-skeleton oc-skeleton-pulse" aria-hidden="true" />
          ) : (
            <DockModeContext value={collapsed ? "rail" : inDrawer ? "drawer" : "sidebar"}>{dock}</DockModeContext>
          )}
        </div>
      </div>

      {!inDrawer && (
        // `SidebarRail`: the sidebar's own edge toggles it, for the pointer only; the keyboard has the trigger and Ctrl/⌘ B.
        <button
          type="button"
          className="oc-sb-rail"
          tabIndex={-1}
          aria-label={t("shell.toggle")}
          title={t("shell.toggle")}
          onClick={() => onCollapsedChange(!isCollapsed)}
        />
      )}
    </nav>
  );
}
