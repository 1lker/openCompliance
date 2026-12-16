import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { useSideNavRenderMode } from "@astryxdesign/core/SideNav";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { useAppShellMobile } from "@astryxdesign/core/AppShell";
import { createContext, useEffect, useMemo, useState, type MouseEvent, type ReactNode } from "react";
import { followRailHref, shortcutAria, shortcutText } from "../CommandMenu";
import type { NavIcon } from "../../workspace-nav";
import { EvidenceSectionIcon, HomeIcon, ProgramSectionIcon, AuditsIcon, SettingsIcon } from "../nav-icons";
import { WorkspaceBrandMark } from "./BrandMark";
import type { ShellNavGroup, ShellNavItem } from "./WorkspaceShellFrame";

/** Where the account dock renders: in the icon rail (avatar only) or in the drawer / sheet (a full row). */
export const DockModeContext = createContext<"rail" | "drawer">("rail");

type PanelGroup = { title?: string; items: ShellNavItem[] };
export type NavSection = { id: string; title: string; icon: NavIcon; groups: PanelGroup[] };

/** Design B: Program's eleven places read as three short runs inside its panel. */
const PROGRAM_SUBGROUPS: readonly { title: string; keys: readonly string[] }[] = [
  { title: "Foundation", keys: ["controls", "frameworks", "policies", "assigned-policies"] },
  { title: "Risk", keys: ["risk-register", "vendors", "incidents", "changes"] },
  { title: "Assurance", keys: ["access-reviews", "internal-audits", "privacy"] },
];

const SECTION_ICONS = {
  home: HomeIcon,
  evidence: EvidenceSectionIcon,
  program: ProgramSectionIcon,
  audits: AuditsIcon,
} satisfies Record<string, NavIcon>;

const PINNED_KEYS = ["controls", "policies", "risk-register", "audits"];

export function buildSections(navGroups: readonly ShellNavGroup[], publicLinks?: readonly ShellNavItem[]): NavSection[] {
  const all = navGroups.flatMap((group) => group.items);
  const sections: NavSection[] = [];
  for (const group of navGroups) {
    if (group.id === "primary") {
      const pinned = PINNED_KEYS.flatMap((key) => all.filter((item) => item.key === key));
      sections.push({
        id: "home",
        title: "Home",
        icon: SECTION_ICONS.home,
        groups: [{ items: [...group.items].reverse() }, ...(pinned.length ? [{ title: "Pinned", items: pinned }] : [])],
      });
      continue;
    }
    if (group.id === "program") {
      const used = new Set<string>();
      const groups: PanelGroup[] = PROGRAM_SUBGROUPS.map((sub) => {
        const items = group.items.filter((item) => sub.keys.includes(item.key));
        items.forEach((item) => used.add(item.key));
        return { title: sub.title, items };
      }).filter((sub) => sub.items.length > 0);
      const rest = group.items.filter((item) => !used.has(item.key));
      if (rest.length) groups.push({ items: rest });
      sections.push({ id: group.id, title: group.title, icon: SECTION_ICONS.program, groups });
      continue;
    }
    sections.push({
      id: group.id,
      title: group.title,
      icon: (SECTION_ICONS as Record<string, NavIcon>)[group.id] ?? AuditsIcon,
      groups: [{ items: [...group.items] }],
    });
  }
  if (publicLinks?.length) {
    sections.unshift({ id: "home", title: "Home", icon: HomeIcon, groups: [{ items: [...publicLinks] }] });
  }
  return sections.filter((section) => section.groups.some((group) => group.items.length > 0));
}

function sectionOfRoute(sections: NavSection[]): string | undefined {
  return sections.find((section) => section.groups.some((group) => group.items.some((item) => item.isSelected && group.title !== "Pinned")))?.id;
}

function firstHref(section: NavSection): string | undefined {
  return section.groups[0]?.items[0]?.href;
}

function NavGlyph({ icon, size = "sm" }: { icon: NavIcon; size?: "sm" | "md" }) {
  return <Icon icon={icon} size={size} color="inherit" />;
}

function unreadText(count: number | undefined) {
  return count !== undefined && count > 0 ? `Inbox, ${count} unread` : "Inbox";
}

/** A quiet count: a small hairline pill, never a black blob. */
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

function SearchField({ onOpen }: { onOpen: () => void }) {
  return (
    <button type="button" className="oc-panel-search" onClick={onOpen} aria-keyshortcuts={shortcutAria()}>
      <Icon icon="search" size="sm" color="secondary" />
      <span className="oc-panel-search-label">Search</span>
      <kbd className="oc-command-shortcut oc-panel-kbd" aria-hidden="true">{shortcutText()}</kbd>
    </button>
  );
}

function RailButton({
  label,
  tooltip,
  icon,
  isActive,
  isCurrent,
  href,
  onClick,
  count,
}: {
  label: string;
  tooltip: string;
  icon: NavIcon;
  isActive?: boolean;
  isCurrent?: boolean;
  href?: string;
  onClick?: (event: MouseEvent) => void;
  count?: number;
}) {
  const content = (
    <>
      <NavGlyph icon={icon} size="md" />
      <CountPill count={count} className="oc-rail-count" />
    </>
  );
  return (
    <Tooltip content={tooltip} placement="end">
      {href ? (
        <a
          href={href}
          className="oc-rail-btn"
          aria-label={label}
          aria-current={isCurrent ? "page" : undefined}
          data-active={isActive ? "true" : undefined}
          onClick={onClick}
        >
          {content}
        </a>
      ) : (
        <button
          type="button"
          className="oc-rail-btn"
          aria-label={label}
          aria-pressed={isActive}
          data-active={isActive ? "true" : undefined}
          onClick={onClick}
        >
          {content}
        </button>
      )}
    </Tooltip>
  );
}

/**
 * Direction B, "two-tier": a slim icon rail of sections beside a panel that lists only the chosen section's places.
 * In the drawer and the phone sheet the same sections become pill chips over one list.
 */
export function TwoTierNav({
  sections,
  headingHref,
  inbox,
  settings,
  dock,
  workspaceNote,
  isCollapsed,
  onCollapsedChange,
  onOpenCommandMenu,
  onNavigate,
  pending,
}: {
  sections: NavSection[];
  headingHref: string;
  inbox?: ShellNavItem;
  settings?: ShellNavItem;
  dock: ReactNode;
  workspaceNote?: string;
  isCollapsed: boolean;
  onCollapsedChange: (collapsed: boolean) => void;
  onOpenCommandMenu?: () => void;
  onNavigate?: (event: MouseEvent) => void;
  pending?: boolean;
}) {
  const renderMode = useSideNavRenderMode();
  const inDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  const routeSection = sectionOfRoute(sections) ?? (settings?.isSelected ? undefined : sections[0]?.id);
  const [shown, setShown] = useState<string | undefined>(routeSection);
  const routeKey = sections.map((s) => s.groups.map((g) => g.items.map((i) => (i.isSelected ? i.key : "")).join("")).join("")).join("|");
  useEffect(() => {
    setShown(routeSection);
  }, [routeSection, routeKey]);
  const shownSection = useMemo(
    () => sections.find((section) => section.id === shown) ?? sections.find((s) => s.id === routeSection) ?? sections[0],
    [sections, shown, routeSection],
  );

  if (inDrawer) {
    return (
      <DrawerNav
        sections={sections}
        shownSection={shownSection}
        onShow={setShown}
        settings={settings}
        dock={dock}
        workspaceNote={workspaceNote}
        onOpenCommandMenu={onOpenCommandMenu}
        onNavigate={onNavigate}
      />
    );
  }

  const panelOpen = !isCollapsed;
  return (
    <nav aria-label="Workspace navigation" className="oc-two-tier" data-collapsed={isCollapsed ? "true" : undefined}>
      <div className="oc-icon-rail">
        <a href={headingHref} className="oc-rail-brand" aria-label="Open Compliance" onClick={onNavigate}>
          <WorkspaceBrandMark />
        </a>
        <div className="oc-rail-sections" role="list">
          {sections.map((section, index) => (
            <div role="listitem" key={section.id} className={index === 1 && inbox ? "oc-rail-after-inbox" : undefined}>
              {index === 1 && inbox && (
                <div className="oc-rail-inbox">
                  <RailButton
                    label={unreadText(inbox.count)}
                    tooltip={inbox.count ? `Inbox · ${inbox.count} unread` : "Inbox"}
                    icon={inbox.icon}
                    href={inbox.href}
                    isActive={inbox.isSelected}
                    isCurrent={inbox.isSelected}
                    count={inbox.count}
                    onClick={onNavigate}
                  />
                  <span className="oc-rail-sep" aria-hidden="true" />
                </div>
              )}
              <RailButton
                label={section.title}
                tooltip={section.title}
                icon={section.icon}
                isActive={!pending && shownSection?.id === section.id && !(inbox?.isSelected && !panelOpen) && !(settings?.isSelected && shown === undefined)}
                onClick={() => {
                  if (panelOpen) {
                    setShown(section.id);
                  } else {
                    const href = firstHref(section);
                    if (href) followRailHref(href);
                  }
                }}
              />
            </div>
          ))}
        </div>
        <div className="oc-rail-foot">
          {!panelOpen && onOpenCommandMenu && (
            <RailButton label="Search" tooltip={`Search (${shortcutText()})`} icon="search" onClick={onOpenCommandMenu} />
          )}
          {!panelOpen && (
            <Tooltip content="Expand sidebar" placement="end">
              <button type="button" className="oc-rail-btn" aria-label="Expand sidebar" onClick={() => onCollapsedChange(false)}>
                <SidebarToggleGlyph isCollapsed />
              </button>
            </Tooltip>
          )}
          {settings && (
            <RailButton
              label={settings.label}
              tooltip={settings.label}
              icon={settings.icon ?? SettingsIcon}
              href={settings.href}
              isActive={settings.isSelected}
              isCurrent={settings.isSelected}
              onClick={onNavigate}
            />
          )}
          <DockModeContext value="rail">
            <div className="oc-rail-account">{dock}</div>
          </DockModeContext>
        </div>
      </div>
      {panelOpen && (
        <div className="oc-section-panel" id="oc-section-panel">
          <div className="oc-panel-head">
            <div className="oc-panel-workspace">
              <span className="oc-panel-workspace-name">Open Compliance</span>
              {workspaceNote && <span className="oc-panel-workspace-note">{workspaceNote}</span>}
            </div>
            <Button
              label="Collapse sidebar"
              tooltip="Collapse sidebar"
              variant="ghost"
              size="sm"
              isIconOnly
              icon={<SidebarToggleGlyph isCollapsed={false} />}
              className="oc-panel-collapse"
              onClick={() => onCollapsedChange(true)}
            />
          </div>
          {onOpenCommandMenu && (
            <div className="oc-panel-search-wrap">
              <SearchField onOpen={onOpenCommandMenu} />
            </div>
          )}
          <div className="oc-panel-scroll">
            {pending || !shownSection ? (
              <div className="oc-panel-skeleton" aria-hidden="true">
                {[0, 1, 2, 3, 4].map((n) => <span key={n} />)}
              </div>
            ) : (
              <>
                <h2 className="oc-panel-title">{shownSection.title}</h2>
                <PanelGroups section={shownSection} onNavigate={onNavigate} />
              </>
            )}
          </div>
        </div>
      )}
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
}: {
  sections: NavSection[];
  shownSection?: NavSection;
  onShow: (id: string) => void;
  settings?: ShellNavItem;
  dock: ReactNode;
  workspaceNote?: string;
  onOpenCommandMenu?: () => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const { closeMobileNav } = useAppShellMobile();
  return (
    <nav aria-label="Workspace navigation" className="oc-drawer-nav">
      <div className="oc-drawer-head">
        {onOpenCommandMenu && (
          <SearchField
            onOpen={() => {
              closeMobileNav();
              onOpenCommandMenu();
            }}
          />
        )}
        <div className="oc-drawer-chips" role="tablist" aria-label="Sections">
          {sections.map((section) => {
            const selected = shownSection?.id === section.id;
            return (
              <button
                key={section.id}
                type="button"
                role="tab"
                aria-selected={selected}
                className="oc-drawer-chip"
                onClick={() => onShow(section.id)}
              >
                <span>{section.title}</span>
              </button>
            );
          })}
        </div>
      </div>
      <div className="oc-drawer-scroll" role="tabpanel" aria-label={shownSection?.title}>
        {shownSection && <PanelGroups section={shownSection} onNavigate={onNavigate} touch />}
      </div>
      {workspaceNote && <div className="oc-drawer-note">{workspaceNote}</div>}
      <div className="oc-drawer-foot">
        <DockModeContext value="drawer">
          <div className="oc-drawer-account">{dock}</div>
        </DockModeContext>
        {settings && (
          <Tooltip content={settings.label} placement="above">
            <a
              href={settings.href}
              className="oc-drawer-settings"
              aria-label={settings.label}
              aria-current={settings.isSelected ? "page" : undefined}
              onClick={onNavigate}
            >
              <NavGlyph icon={settings.icon} size="md" />
            </a>
          </Tooltip>
        )}
      </div>
    </nav>
  );
}
