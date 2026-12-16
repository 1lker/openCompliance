import { useAppShellMobile } from "@astryxdesign/core/AppShell";
import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuGroup, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import { useSideNavRenderMode } from "@astryxdesign/core/SideNav";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import {
  createContext,
  Fragment,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
  type RefObject,
} from "react";
import { shortcutAria, shortcutText } from "../CommandMenu";
import type { NavIcon } from "../../workspace-nav";
import { AuditsIcon, EvidenceSectionIcon, HomeIcon, ProgramSectionIcon, SettingsIcon } from "../nav-icons";
import { WorkspaceBrandMark } from "./BrandMark";
import type { ShellNavGroup, ShellNavItem } from "./WorkspaceShellFrame";

/** Where the account dock renders: in the icon rail (avatar only) or in the drawer / sheet (a full row). */
export const DockModeContext = createContext<"rail" | "drawer">("rail");

type PanelGroup = { title?: string; items: readonly ShellNavItem[] };
export type NavSection = { id: string; title: string; icon: NavIcon; groups: readonly PanelGroup[] };

/** The Home panel's second group: the registers a member opens most, repeated there one click from Home. */
const PINNED_GROUP_TITLE = "Pinned";
const PINNED_KEYS = ["controls", "policies", "risk-register", "audits"];

/** Program's eleven places read as three short runs inside its panel. */
const PROGRAM_SUBGROUPS: readonly { title: string; keys: readonly string[] }[] = [
  { title: "Foundation", keys: ["controls", "frameworks", "policies", "assigned-policies"] },
  { title: "Risk", keys: ["risk-register", "vendors", "incidents", "changes"] },
  { title: "Assurance", keys: ["access-reviews", "internal-audits", "privacy"] },
];

const SECTION_ICONS: Partial<Record<string, NavIcon>> = {
  evidence: EvidenceSectionIcon,
  audits: AuditsIcon,
};

/**
 * The rail's sections from the member's navigation groups: Home (Home and My work, then the pinned registers), Evidence,
 * Program (in three runs) and Audits. A section with no page the member may open is left out, so its rail icon and
 * panel never show empty.
 */
export function buildSections(navGroups: readonly ShellNavGroup[], publicLinks?: readonly ShellNavItem[]): NavSection[] {
  const all = navGroups.flatMap((group) => group.items);
  const sections: NavSection[] = [];
  if (publicLinks?.length) {
    sections.push({ id: "home", title: "Home", icon: HomeIcon, groups: [{ items: publicLinks }] });
  }
  for (const group of navGroups) {
    if (group.id === "primary") {
      const pinned = PINNED_KEYS.flatMap((key) => all.filter((item) => item.key === key));
      sections.push({
        id: "home",
        title: "Home",
        icon: HomeIcon,
        groups: [{ items: [...group.items].reverse() }, ...(pinned.length ? [{ title: PINNED_GROUP_TITLE, items: pinned }] : [])],
      });
      continue;
    }
    if (group.id === "program") {
      const used = new Set<string>();
      const groups: PanelGroup[] = PROGRAM_SUBGROUPS.map((sub) => {
        const items = group.items.filter((item) => sub.keys.includes(item.key));
        items.forEach((item) => used.add(item.key));
        return { title: sub.title, items };
      });
      const rest = group.items.filter((item) => !used.has(item.key));
      if (rest.length) groups.push({ items: rest });
      // Runs of one page are no runs: a member with few Program pages reads one plain list.
      const filled = groups.filter((sub) => sub.items.length > 0);
      const panelGroups = filled.length > 1 && filled.some((sub) => sub.items.length > 1)
        ? filled
        : [{ items: group.items }];
      sections.push({ id: group.id, title: group.title, icon: ProgramSectionIcon, groups: panelGroups });
      continue;
    }
    sections.push({
      id: group.id,
      title: group.title,
      icon: SECTION_ICONS[group.id] ?? AuditsIcon,
      groups: [{ items: group.items }],
    });
  }
  return sections.filter((section) => section.groups.some((group) => group.items.length > 0));
}

/** The section that holds the current page, never through the pinned copies on Home. */
function sectionOfRoute(sections: readonly NavSection[]): string | undefined {
  return sections.find((section) =>
    section.groups.some((group) => group.title !== PINNED_GROUP_TITLE && group.items.some((item) => item.isSelected)),
  )?.id;
}

/** Changes whenever the current page does, so a section picked on one page does not outlive it. */
function routeSignature(sections: readonly NavSection[], inbox?: ShellNavItem, settings?: ShellNavItem): string {
  const selected = sections.flatMap((section) => section.groups.flatMap((group) => group.items))
    .filter((item) => item.isSelected)
    .map((item) => item.key);
  if (inbox?.isSelected) selected.push(inbox.key);
  if (settings?.isSelected) selected.push(settings.key);
  return selected.join("|");
}

/** The inbox's name with its unread count, as a screen reader hears it. */
export function inboxLabel(count: number | undefined): string {
  return count !== undefined && count > 0 ? `Inbox, ${count} unread` : "Inbox";
}

function NavGlyph({ icon, size = "sm" }: { icon: NavIcon; size?: "sm" | "md" }) {
  return <Icon icon={icon} size={size} color="inherit" />;
}

/** A quiet count: a small hairline pill in secondary ink. Its number is part of the owner's accessible name instead. */
export function CountPill({ count, className }: { count?: number; className?: string }) {
  if (!count || count <= 0) return null;
  return (
    <span className={className ? `oc-count-pill ${className}` : "oc-count-pill"} aria-hidden="true">
      {count > 99 ? "99+" : count}
    </span>
  );
}

function SidebarToggleGlyph({ isCollapsed }: { isCollapsed: boolean }) {
  return (
    <svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none">
      <rect x="2" y="2.5" width="12" height="11" rx="2.25" stroke="currentColor" strokeWidth="1.3" />
      <path d="M6 2.75V13.25" stroke="currentColor" strokeWidth="1.3" />
      {isCollapsed ? (
        <path d="M8.75 6.5L10.25 8L8.75 9.5" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
      ) : (
        <path d="M10.25 6.5L8.75 8L10.25 9.5" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
      )}
    </svg>
  );
}

function PanelItem({ item, onNavigate, touch }: { item: ShellNavItem; onNavigate?: (event: MouseEvent) => void; touch?: boolean }) {
  return (
    <li>
      <a
        href={item.href}
        className="oc-panel-link"
        data-touch={touch ? "true" : undefined}
        aria-current={item.isSelected ? "page" : undefined}
        onClick={onNavigate}
      >
        <span className="oc-panel-link-icon"><NavGlyph icon={item.icon} /></span>
        <span className="oc-panel-link-label">{item.label}</span>
        <CountPill count={item.count} />
      </a>
    </li>
  );
}

function PanelGroups({ section, onNavigate, touch }: { section: NavSection; onNavigate?: (event: MouseEvent) => void; touch?: boolean }) {
  return (
    <div className="oc-panel-groups">
      {section.groups.map((group, index) => (
        <div key={group.title ?? index} className="oc-panel-group" role="group" aria-label={group.title ?? section.title}>
          {group.title && <div className="oc-panel-group-title" aria-hidden="true">{group.title}</div>}
          <ul className="oc-panel-list">
            {group.items.map((item) => (
              <PanelItem key={item.key} item={item} onNavigate={onNavigate} touch={touch} />
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

function PanelSkeleton() {
  return (
    <div className="oc-panel-skeleton oc-skeleton-pulse" aria-hidden="true">
      {[0, 1, 2, 3, 4].map((n) => <span key={n} />)}
    </div>
  );
}

function SearchField({ onOpen }: { onOpen: () => void }) {
  return (
    <button type="button" className="oc-panel-search" onClick={onOpen} aria-keyshortcuts={shortcutAria()}>
      <Icon icon="search" size="sm" color="inherit" />
      <span className="oc-panel-search-label">Search</span>
      <kbd className="oc-command-shortcut oc-panel-kbd" aria-hidden="true">{shortcutText()}</kbd>
    </button>
  );
}

function RailLink({
  item,
  label,
  tooltip,
  count,
  onNavigate,
}: {
  item: ShellNavItem;
  label: string;
  tooltip: string;
  count?: number;
  onNavigate?: (event: MouseEvent) => void;
}) {
  return (
    <Tooltip content={tooltip} placement="end">
      <a
        href={item.href}
        className="oc-rail-btn"
        aria-label={label}
        aria-current={item.isSelected ? "page" : undefined}
        data-active={item.isSelected ? "true" : undefined}
        onClick={onNavigate}
      >
        <NavGlyph icon={item.icon ?? SettingsIcon} size="md" />
        <CountPill count={count} className="oc-rail-count" />
      </a>
    </Tooltip>
  );
}

/**
 * A section's icon in the collapsed rail: it opens a menu of the section's pages beside it (Enter, Space or an arrow key
 * from the keyboard; Escape, Tab or a click elsewhere closes it), so every page stays two clicks away with no panel.
 */
function SectionFlyout({
  section,
  isActive,
  onNavigate,
}: {
  section: NavSection;
  isActive: boolean;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const [isOpen, setOpen] = useState(false);
  const rows = (group: PanelGroup) => group.items.map((item) => (
    <DropdownMenuItem
      key={item.key}
      href={item.href}
      label={item.label}
      icon={<NavGlyph icon={item.icon} />}
      aria-current={item.isSelected ? "page" : undefined}
      className="oc-flyout-item"
      onClick={onNavigate}
    />
  ));
  return (
    <DropdownMenu
      placement="end"
      alignment="start"
      menuWidth={200}
      menuMaxHeight={520}
      isMenuOpen={isOpen}
      onOpenChange={setOpen}
      aria-label={section.title}
      // Inside the rail's scope a chosen page follows the rail's rules: its canonical address and no "came from" link.
      data-oc-nav="rail"
      className="oc-section-flyout"
      renderTrigger={(triggerProps) => (
        <Tooltip content={section.title} placement="end" isEnabled={!isOpen}>
          <button
            type="button"
            className="oc-rail-btn"
            aria-label={section.title}
            data-active={isActive ? "true" : undefined}
            {...triggerProps}
          >
            <NavGlyph icon={section.icon} size="md" />
          </button>
        </Tooltip>
      )}
    >
      {section.groups.map((group, index) => {
        // The first run carries the section's name, so the menu says which section it lists.
        const title = group.title ?? (index === 0 ? section.title : undefined);
        return title ? (
          <DropdownMenuGroup key={title} title={title}>{rows(group)}</DropdownMenuGroup>
        ) : (
          <Fragment key={index}>{rows(group)}</Fragment>
        );
      })}
    </DropdownMenu>
  );
}

/**
 * Keeps the current page's row in view in a scrolling list whenever the list it is in shows (a short window, or the
 * phone's sheet), scrolling the list alone and never the page.
 */
function useCurrentRowInView(scrollerRef: RefObject<HTMLElement | null>, shownList: string) {
  useEffect(() => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    const reveal = () => {
      const current = scroller.querySelector<HTMLElement>('[aria-current="page"]');
      if (!current) return;
      const box = scroller.getBoundingClientRect();
      const row = current.getBoundingClientRect();
      if (box.height === 0 || row.height === 0) return;
      if (row.top < box.top) scroller.scrollTop -= box.top - row.top;
      else if (row.bottom > box.bottom) scroller.scrollTop += row.bottom - box.bottom;
    };
    reveal();
    // The window can shorten, and a drawer or sheet lays its list out only once it opens.
    let lastHeight = scroller.clientHeight;
    const observer = new ResizeObserver(() => {
      if (scroller.clientHeight === lastHeight) return;
      lastHeight = scroller.clientHeight;
      reveal();
    });
    observer.observe(scroller);
    return () => observer.disconnect();
  }, [scrollerRef, shownList]);
}

/**
 * Moves focus to the sidebar toggle that replaced the one just used (Collapse and Expand sit in different places), so a
 * keyboard member keeps their place instead of landing on the page body.
 */
function useToggleFocus(isCollapsed: boolean, pendingRef: RefObject<boolean>) {
  const collapseRef = useRef<HTMLButtonElement>(null);
  const expandRef = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    if (!pendingRef.current) return;
    pendingRef.current = false;
    (isCollapsed ? expandRef : collapseRef).current?.focus();
  }, [isCollapsed, pendingRef]);
  return { collapseRef, expandRef };
}

/**
 * Direction B, "two-tier": a 56 px icon rail of sections beside a 220 px panel that lists only one section's pages. The
 * panel follows the route; a section icon shows its pages in the panel without navigating. Collapsed, the rail stands
 * alone and each section icon opens its pages as a menu. In the drawer and the phone sheet the sections become pill
 * tabs over one list.
 */
export function TwoTierNav({
  sections,
  headingHref,
  inbox,
  settings,
  dock,
  workspaceName,
  workspaceNote,
  isCollapsed,
  onCollapsedChange,
  toggleFocusPendingRef,
  onOpenCommandMenu,
  onNavigate,
  pending,
}: {
  sections: readonly NavSection[];
  headingHref: string;
  inbox?: ShellNavItem;
  settings?: ShellNavItem;
  dock: ReactNode;
  /** The workspace's name for the panel's header; the product's name while the workspace has none. */
  workspaceName: ReactNode;
  /** A short line under the name, such as "Example workspace". */
  workspaceNote?: ReactNode;
  isCollapsed: boolean;
  onCollapsedChange: (collapsed: boolean) => void;
  /** Set by a caller that toggles the sidebar on the member's behalf (the command menu) to move focus to the new toggle. */
  toggleFocusPendingRef: RefObject<boolean>;
  onOpenCommandMenu?: () => void;
  onNavigate?: (event: MouseEvent) => void;
  pending?: boolean;
}) {
  const renderMode = useSideNavRenderMode();
  const inDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  const routeSection = sectionOfRoute(sections);
  const signature = routeSignature(sections, inbox, settings);
  // A section the member picked shows until the page changes; then the panel follows the route again. Derived during
  // render rather than reset in an effect, so a navigation never paints the old section's list for a frame.
  const [picked, setPicked] = useState<{ id: string; signature: string } | null>(null);
  const pickedId = picked && picked.signature === signature && sections.some((section) => section.id === picked.id)
    ? picked.id
    : undefined;
  const shownSection = sections.find((section) => section.id === (pickedId ?? routeSection)) ?? sections[0];
  const pick = (id: string) => setPicked({ id, signature });
  const { collapseRef, expandRef } = useToggleFocus(isCollapsed, toggleFocusPendingRef);
  const panelScrollRef = useRef<HTMLDivElement>(null);
  useCurrentRowInView(panelScrollRef, `${signature} ${shownSection?.id} ${pending} ${isCollapsed}`);

  if (inDrawer) {
    return (
      <DrawerNav
        sections={sections}
        shownSection={shownSection}
        onShow={pick}
        settings={settings}
        dock={dock}
        workspaceNote={workspaceNote}
        onOpenCommandMenu={onOpenCommandMenu}
        onNavigate={onNavigate}
        pending={pending}
      />
    );
  }

  const toggle = (collapsed: boolean) => {
    toggleFocusPendingRef.current = true;
    onCollapsedChange(collapsed);
  };
  // The white tile marks the section the panel shows; collapsed, the section of the current page.
  const activeId = isCollapsed ? routeSection : pickedId ?? routeSection;
  const homeIndex = Math.max(0, sections.findIndex((section) => section.id === "home"));
  const inboxTile = inbox && (
    <li className="oc-rail-inbox">
      <RailLink
        item={inbox}
        label={inboxLabel(inbox.count)}
        tooltip={inbox.count ? `Inbox, ${inbox.count} unread` : "Inbox"}
        count={inbox.count}
        onNavigate={onNavigate}
      />
    </li>
  );

  return (
    <nav
      aria-label="Workspace navigation"
      data-pending={pending ? "true" : undefined}
      className="oc-two-tier"
      data-oc-nav="rail"
      data-collapsed={isCollapsed ? "true" : undefined}
    >
      <div className="oc-icon-rail">
        <a href={headingHref} className="oc-rail-brand" aria-label="Open Compliance" onClick={onNavigate}>
          <WorkspaceBrandMark />
        </a>
        <ul className="oc-rail-sections" aria-label="Sections">
          {sections.map((section, index) => (
            <Fragment key={section.id}>
              <li>
                {isCollapsed ? (
                  <SectionFlyout section={section} isActive={activeId === section.id} onNavigate={onNavigate} />
                ) : (
                  <Tooltip content={section.title} placement="end">
                    <button
                      type="button"
                      className="oc-rail-btn"
                      aria-label={section.title}
                      aria-controls="oc-section-panel"
                      aria-pressed={shownSection?.id === section.id}
                      data-active={activeId === section.id ? "true" : undefined}
                      onClick={() => pick(section.id)}
                    >
                      <NavGlyph icon={section.icon} size="md" />
                    </button>
                  </Tooltip>
                )}
              </li>
              {index === homeIndex && inboxTile}
            </Fragment>
          ))}
          {sections.length === 0 && inboxTile}
        </ul>
      </div>
      {!isCollapsed && (
        <div className="oc-section-panel" id="oc-section-panel">
          <div className="oc-panel-head">
            <div className="oc-panel-workspace">
              <span className="oc-panel-workspace-name">{workspaceName}</span>
              {workspaceNote && <span className="oc-panel-workspace-note">{workspaceNote}</span>}
            </div>
            <Button
              ref={collapseRef}
              label="Collapse sidebar"
              tooltip="Collapse sidebar"
              variant="ghost"
              size="sm"
              isIconOnly
              icon={<SidebarToggleGlyph isCollapsed={false} />}
              className="oc-panel-collapse"
              onClick={() => toggle(true)}
            />
          </div>
          {onOpenCommandMenu && (
            <div className="oc-panel-search-wrap">
              <SearchField onOpen={onOpenCommandMenu} />
            </div>
          )}
          <div className="oc-panel-scroll" ref={panelScrollRef}>
            {pending || !shownSection ? (
              <PanelSkeleton />
            ) : (
              <>
                <div className="oc-panel-title">{shownSection.title}</div>
                <PanelGroups section={shownSection} onNavigate={onNavigate} />
              </>
            )}
          </div>
        </div>
      )}
      <div className="oc-rail-foot">
        {isCollapsed && onOpenCommandMenu && (
          <Tooltip content={`Search (${shortcutText()})`} placement="end">
            <button
              type="button"
              className="oc-rail-btn"
              aria-label="Search"
              aria-keyshortcuts={shortcutAria()}
              onClick={onOpenCommandMenu}
            >
              <NavGlyph icon="search" size="md" />
            </button>
          </Tooltip>
        )}
        {isCollapsed && (
          <Tooltip content="Expand sidebar" placement="end">
            <button
              ref={expandRef}
              type="button"
              className="oc-rail-btn"
              aria-label="Expand sidebar"
              onClick={() => toggle(false)}
            >
              <SidebarToggleGlyph isCollapsed />
            </button>
          </Tooltip>
        )}
        {settings && <RailLink item={settings} label={settings.label} tooltip={settings.label} onNavigate={onNavigate} />}
        <div className="oc-rail-account">
          {pending ? (
            <span className="oc-rail-account-skeleton oc-skeleton-pulse" aria-hidden="true" />
          ) : (
            <DockModeContext value="rail">{dock}</DockModeContext>
          )}
        </div>
      </div>
    </nav>
  );
}

function DrawerNav({
  sections,
  shownSection,
  onShow,
  settings,
  dock,
  workspaceNote,
  onOpenCommandMenu,
  onNavigate,
  pending,
}: {
  sections: readonly NavSection[];
  shownSection?: NavSection;
  onShow: (id: string) => void;
  settings?: ShellNavItem;
  dock: ReactNode;
  workspaceNote?: ReactNode;
  onOpenCommandMenu?: () => void;
  onNavigate?: (event: MouseEvent) => void;
  pending?: boolean;
}) {
  const { closeMobileNav } = useAppShellMobile();
  // A chosen page closes the drawer or sheet; a modified click opens it elsewhere and leaves the list open.
  const follow = (event: MouseEvent) => {
    onNavigate?.(event);
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
    closeMobileNav();
  };
  const tabsRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  useCurrentRowInView(listRef, `${shownSection?.id} ${pending}`);
  // The section tabs are one stop for Tab: the arrow keys, Home and End move between them, as in any tab list.
  const onTabsKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const tabs = [...(tabsRef.current?.querySelectorAll<HTMLButtonElement>('[role="tab"]') ?? [])];
    const index = tabs.findIndex((tab) => tab === document.activeElement);
    if (index < 0) return;
    const next = event.key === "ArrowRight" || event.key === "ArrowDown"
      ? tabs[(index + 1) % tabs.length]
      : event.key === "ArrowLeft" || event.key === "ArrowUp"
        ? tabs[(index - 1 + tabs.length) % tabs.length]
        : event.key === "Home"
          ? tabs[0]
          : event.key === "End"
            ? tabs[tabs.length - 1]
            : undefined;
    if (!next) return;
    event.preventDefault();
    next.focus();
    next.click();
  };
  return (
    <nav aria-label="Workspace navigation" data-pending={pending ? "true" : undefined} className="oc-drawer-nav" data-oc-nav="rail">
      <div className="oc-drawer-head">
        {onOpenCommandMenu && (
          <SearchField
            onOpen={() => {
              // The palette replaces the drawer, so a chosen page is not left under it.
              closeMobileNav();
              onOpenCommandMenu();
            }}
          />
        )}
        {sections.length > 1 && (
          <div className="oc-drawer-chips" role="tablist" aria-label="Sections" ref={tabsRef} onKeyDown={onTabsKeyDown}>
            {sections.map((section) => {
              const selected = shownSection?.id === section.id;
              return (
                <button
                  key={section.id}
                  id={`oc-drawer-tab-${section.id}`}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  aria-controls="oc-drawer-panel"
                  tabIndex={selected ? 0 : -1}
                  className="oc-drawer-chip"
                  onClick={() => onShow(section.id)}
                >
                  <span>{section.title}</span>
                </button>
              );
            })}
          </div>
        )}
      </div>
      <div
        ref={listRef}
        className="oc-drawer-scroll"
        id="oc-drawer-panel"
        role={sections.length > 1 ? "tabpanel" : undefined}
        aria-labelledby={sections.length > 1 && shownSection ? `oc-drawer-tab-${shownSection.id}` : undefined}
      >
        {pending || !shownSection ? <PanelSkeleton /> : <PanelGroups section={shownSection} onNavigate={follow} touch />}
      </div>
      {workspaceNote && <div className="oc-drawer-note">{workspaceNote}</div>}
      <div className="oc-drawer-foot">
        <div className="oc-drawer-account">
          {pending ? (
            <span className="oc-drawer-account-skeleton oc-skeleton-pulse" aria-hidden="true" />
          ) : (
            <DockModeContext value="drawer">{dock}</DockModeContext>
          )}
        </div>
        {/* No tooltip in the drawer: it is touch-first, and a tooltip would take the Escape that closes the drawer. */}
        {settings && (
          <a
            href={settings.href}
            className="oc-drawer-settings"
            aria-label={settings.label}
            aria-current={settings.isSelected ? "page" : undefined}
            onClick={follow}
          >
            <NavGlyph icon={settings.icon} size="md" />
          </a>
        )}
      </div>
    </nav>
  );
}
