import { useAppShellMobile } from "@astryxdesign/core/AppShell";
import { DropdownMenu, DropdownMenuDivider, DropdownMenuGroup, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { useSideNavRenderMode } from "@astryxdesign/core/SideNav";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import {
  Archive,
  Check,
  ChevronRight,
  ChevronsUpDown,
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
import { createContext, useId, useState, type MouseEvent, type ReactNode, type SVGProps } from "react";
import { shortcutAria, shortcutText } from "../CommandMenu";
import { WorkspaceBrandMark } from "./BrandMark";
import type { ShellNavGroup, ShellNavItem } from "./WorkspaceShellFrame";

/** Where the account dock renders: the icon column (avatar only), the open sidebar or the sheet (a full row). */
export const DockModeContext = createContext<"rail" | "drawer" | "sidebar">("rail");

/** The inbox's name with its unread count, as a screen reader hears it. */
function inboxLabel(count: number | undefined): string {
  return count !== undefined && count > 0 ? `Inbox, ${count} unread` : "Inbox";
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
  return <span className="oc-sb-badge" aria-hidden="true">{count > 999 ? "999+" : count}</span>;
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
      <span className="oc-sb-label">{item.label}</span>
      <MenuBadge count={item.count} />
      {hasCount && <span className="oc-sb-dot" aria-hidden="true" />}
    </a>
  );
  return (
    <li className="oc-sb-item">
      {collapsed ? <Tooltip content={label ?? item.label} placement="end">{link}</Tooltip> : link}
    </li>
  );
}

/** A section as a `Collapsible`: icon, name and a chevron that turns when its pages show in the `SidebarMenuSub` below. */
function SectionCollapsible({
  group,
  isOpen,
  onToggle,
  onNavigate,
}: {
  group: ShellNavGroup;
  isOpen: boolean;
  onToggle: () => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const subId = useId();
  const holdsCurrent = group.items.some((item) => item.isSelected);
  return (
    <li className="oc-sb-item" data-open={isOpen ? "true" : undefined}>
      <button
        type="button"
        className="oc-sb-btn"
        aria-expanded={isOpen}
        aria-controls={subId}
        // Closed over the current page, the section itself carries the mark so the member still sees where they are.
        data-active={holdsCurrent && !isOpen ? "true" : undefined}
        onClick={onToggle}
      >
        <Glyph icon={SECTION_ICONS[group.id] ?? FileSearch} />
        <span className="oc-sb-label">{group.title}</span>
        <ChevronRight className="oc-sb-chevron" size={16} strokeWidth={1.75} aria-hidden="true" />
      </button>
      <div className="oc-sb-collapse" id={subId}>
        <div className="oc-sb-collapse-inner">
          <ul className="oc-sb-sub" aria-label={group.title}>
            {group.items.map((item) => (
              <li key={item.key}>
                <a
                  href={item.href}
                  className="oc-sb-sub-btn"
                  aria-current={item.isSelected ? "page" : undefined}
                  onClick={onNavigate}
                >
                  <span>{item.label}</span>
                </a>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </li>
  );
}

/** A section in the icon column: its icon opens the section's pages as a menu beside it. */
function SectionFlyout({ group, onNavigate }: { group: ShellNavGroup; onNavigate?: (event: MouseEvent) => void }) {
  const [isOpen, setOpen] = useState(false);
  const holdsCurrent = group.items.some((item) => item.isSelected);
  return (
    <li className="oc-sb-item">
      <DropdownMenu
        placement="end"
        alignment="start"
        menuWidth={208}
        menuMaxHeight={520}
        isMenuOpen={isOpen}
        onOpenChange={setOpen}
        aria-label={group.title}
        data-oc-nav="rail"
        className="oc-section-flyout"
        renderTrigger={(triggerProps) => (
          <Tooltip content={group.title} placement="end" isEnabled={!isOpen}>
            <button
              type="button"
              className="oc-sb-btn"
              aria-label={group.title}
              data-active={holdsCurrent ? "true" : undefined}
              {...triggerProps}
            >
              <Glyph icon={SECTION_ICONS[group.id] ?? FileSearch} />
            </button>
          </Tooltip>
        )}
      >
        <DropdownMenuGroup title={group.title}>
          {group.items.map((item) => (
            <DropdownMenuItem
              key={item.key}
              href={item.href}
              label={item.label}
              aria-current={item.isSelected ? "page" : undefined}
              className="oc-flyout-item"
              onClick={onNavigate}
            />
          ))}
        </DropdownMenuGroup>
      </DropdownMenu>
    </li>
  );
}

/** `TeamSwitcher`: the brand mark, the workspace's name over one short line, and the chevrons that say it opens. */
function TeamSwitcher({
  workspaceName,
  workspaceNote,
  settings,
  collapsed,
  inDrawer,
  onToggleCollapsed,
  onNavigate,
}: {
  workspaceName: ReactNode;
  workspaceNote?: ReactNode;
  settings?: ShellNavItem;
  collapsed: boolean;
  inDrawer: boolean;
  onToggleCollapsed?: () => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const [isOpen, setOpen] = useState(false);
  return (
    <DropdownMenu
      placement={inDrawer ? "below" : "end"}
      alignment="start"
      menuWidth={224}
      isMenuOpen={isOpen}
      onOpenChange={setOpen}
      aria-label="Workspace"
      data-oc-nav="rail"
      className="oc-sb-team-menu"
      renderTrigger={(triggerProps) => (
        <button type="button" className="oc-sb-btn oc-sb-btn-lg" aria-label="Workspace" {...triggerProps}>
          <WorkspaceBrandMark />
          <span className="oc-sb-lg-text">
            <span className="oc-sb-lg-name">{workspaceName}</span>
            <span className="oc-sb-lg-note">{workspaceNote ?? "Workspace"}</span>
          </span>
          <ChevronsUpDown className="oc-sb-updown" size={16} strokeWidth={1.75} aria-hidden="true" />
        </button>
      )}
    >
      <DropdownMenuGroup title="Workspace">
        <DropdownMenuItem
          label={workspaceName}
          icon={<span className="oc-sb-team-mark"><WorkspaceBrandMark /></span>}
          endContent={<Check size={16} strokeWidth={1.75} aria-hidden="true" />}
          aria-current="true"
          onClick={() => setOpen(false)}
        />
      </DropdownMenuGroup>
      {(settings || onToggleCollapsed) && <DropdownMenuDivider />}
      {settings && (
        <DropdownMenuItem href={settings.href} label="Workspace settings" icon={SettingsMenuIcon} onClick={onNavigate} />
      )}
      {onToggleCollapsed && !inDrawer && (
        <DropdownMenuItem
          label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          icon={PanelMenuIcon}
          endContent={<kbd className="oc-sb-kbd">{shortcutText().replace("K", "B")}</kbd>}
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
  dock,
  workspaceName,
  workspaceNote,
  isCollapsed,
  onCollapsedChange,
  onOpenCommandMenu,
  onNavigate,
  pending,
}: {
  navGroups: readonly ShellNavGroup[];
  publicLinks?: readonly ShellNavItem[];
  inbox?: ShellNavItem;
  settings?: ShellNavItem;
  dock: ReactNode;
  workspaceName: ReactNode;
  workspaceNote?: ReactNode;
  isCollapsed: boolean;
  onCollapsedChange: (collapsed: boolean) => void;
  onOpenCommandMenu?: () => void;
  onNavigate?: (event: MouseEvent) => void;
  pending?: boolean;
}) {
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
      aria-label="Workspace navigation"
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
            workspaceNote={workspaceNote}
            settings={settings}
            collapsed={collapsed}
            inDrawer={inDrawer}
            onToggleCollapsed={() => onCollapsedChange(!isCollapsed)}
            onNavigate={follow}
          />
          {inDrawer && (
            <button type="button" className="oc-sb-close" aria-label="Close navigation" onClick={closeMobileNav}>
              <X size={16} strokeWidth={1.75} aria-hidden="true" />
            </button>
          )}
        </div>
        {openSearch && (collapsed ? (
          <Tooltip content={`Search (${shortcutText()})`} placement="end">
            <button type="button" className="oc-sb-btn" aria-label="Search" aria-keyshortcuts={shortcutAria()} onClick={openSearch}>
              <Glyph icon={Search} />
            </button>
          </Tooltip>
        ) : (
          <button type="button" className="oc-sb-search" onClick={openSearch} aria-keyshortcuts={shortcutAria()}>
            <Glyph icon={Search} />
            <span className="oc-sb-search-label">Search</span>
            <kbd className="oc-command-shortcut oc-sb-kbd" aria-hidden="true">{shortcutText()}</kbd>
          </button>
        ))}
      </div>

      <div className="oc-sb-content">
        {pending ? <Skeleton /> : (
          <>
            {(overviewItems.length > 0 || inbox) && (
              <div className="oc-sb-group" role="group" aria-labelledby="oc-sb-group-overview">
                <div className="oc-sb-group-label" id="oc-sb-group-overview">Overview</div>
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
                    <MenuLink item={inbox} icon={Inbox} label={inboxLabel(inbox.count)} collapsed={collapsed} onNavigate={follow} />
                  )}
                </ul>
              </div>
            )}
            {sections.length > 0 && (
              <div className="oc-sb-group" role="group" aria-labelledby="oc-sb-group-workspace">
                <div className="oc-sb-group-label" id="oc-sb-group-workspace">Workspace</div>
                <ul className="oc-sb-menu">
                  {sections.map((group) => collapsed ? (
                    <SectionFlyout key={group.id} group={group} onNavigate={follow} />
                  ) : (
                    <SectionCollapsible
                      key={group.id}
                      group={group}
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
        {settings && (
          <ul className="oc-sb-menu">
            <MenuLink item={settings} icon={Settings} collapsed={collapsed} onNavigate={follow} />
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
          aria-label="Toggle sidebar"
          title="Toggle sidebar"
          onClick={() => onCollapsedChange(!isCollapsed)}
        />
      )}
    </nav>
  );
}
