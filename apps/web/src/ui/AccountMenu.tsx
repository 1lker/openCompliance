import { initialsOf, tintOf } from "./PersonAvatar";
import { useTranslation } from "react-i18next";
import {
  DropdownMenu,
  DropdownMenuDivider,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  type DropdownMenuButtonProps,
  type DropdownMenuSubMenuPresentation,
  type DropdownMenuTriggerProps,
} from "@astryxdesign/core/DropdownMenu";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { VStack } from "@astryxdesign/core/VStack";
import { Bell, BookOpen, ChevronsUpDown, Contrast, ExternalLink, Keyboard, LifeBuoy, LogOut, MessageSquare } from "lucide-react";
import { use, useState, type FocusEvent, type ReactNode, type SVGProps } from "react";
import { APPEARANCE_MENU_MAX_HEIGHT } from "./AppearanceAccentGrid";
import { formatDayMonth } from "./format";
import { DOCS_SITE_URL } from "./GuideLinks";
import { SubMenu } from "./overlay/SubMenu";
import { shortcuts } from "./shortcuts";
import { DockModeContext } from "./layout/AppSidebar";
import { Person, type PersonRecord } from "./Person";
import "./account-menu.css";

export type AccountMenuLayout = "rail" | "collapsed" | "topbar";

export type AccountMenuRoleOption = {
  id: string;
  displayName: string;
  roleLabel: string;
};

export type AccountMenuProps = {
  /** Signed-in person, or null when no name is known: the row then reads "Name not set". */
  person: PersonRecord | null;
  /** Human-readable role label (e.g. "Operator", "Reviewer", "Tester", "Participant"). */
  role: string;
  /** Workspace display name when available — never the raw workspace ID. */
  workspace?: string;
  /** Marks the synthetic example workspace beside the account row. */
  workspaceTag?: ReactNode;
  /** Whether the active session is in the synthetic example workspace. */
  isExampleWorkspace?: boolean;
  /** Where the account trigger sits: expanded rail / drawer, collapsed rail, or top bar. */
  layout?: AccountMenuLayout;
  /** Submenu display mode; narrow layouts drill in so nested items stay within the viewport. */
  submenuPresentation?: DropdownMenuSubMenuPresentation;
  /** Example-workspace role switcher; omitted outside the example workspace. */
  switchRole?: {
    currentId: string;
    options: readonly AccountMenuRoleOption[];
    pending?: boolean;
    onSelect: (memberId: string) => void;
  };
  /** Theme and accent radio items shown inside the Appearance submenu. */
  appearanceContent: ReactNode;
  /** `What's new` at the top of Help: the newest features and the changelog; leave out for members of other organisations. */
  news?: {
    items: readonly { id: string; label: string; day: string; onOpen: () => void }[];
    onChangelog: () => void;
  };
  /** Opens the list of keyboard shortcuts; leave out where there is none, or no keyboard. */
  onShortcuts?: () => void;
  /** Opens the About dialog. */
  onAbout: () => void;
  /** `Send feedback`: opens the dialog, or the address this server's operator named; leave out where it is off. */
  feedback?: { onOpen: () => void } | { address: string };
  /** Signs out the current workspace session. */
  onSignOut: () => void;
  /** Opens the signed-in member's notification choices; leave out where the member has none to make. */
  onNotifications?: () => void;
  /** Disables Sign out while the sign-out request is in flight. */
  signOutBusy?: boolean;
};

function AppearanceIcon(props: SVGProps<SVGSVGElement>) {
  return <Contrast size="1em" aria-hidden="true" {...props} />;
}

function NotificationsIcon(props: SVGProps<SVGSVGElement>) {
  return <Bell size="1em" aria-hidden="true" {...props} />;
}

function FeedbackIcon(props: SVGProps<SVGSVGElement>) {
  return <MessageSquare size="1em" aria-hidden="true" {...props} />;
}

function HelpIcon(props: SVGProps<SVGSVGElement>) {
  return <LifeBuoy size="1em" aria-hidden="true" {...props} />;
}

function DocumentationIcon(props: SVGProps<SVGSVGElement>) {
  return <BookOpen size="1em" aria-hidden="true" {...props} />;
}

function ShortcutsIcon(props: SVGProps<SVGSVGElement>) {
  return <Keyboard size="1em" aria-hidden="true" {...props} />;
}

/** One stop on the line that joins the newest features to the changelog. */
const newsMark = <span className="oc-news-mark" aria-hidden="true" />;

function SignOutIcon(props: SVGProps<SVGSVGElement>) {
  return <LogOut size="1em" aria-hidden="true" {...props} />;
}

function scrollFocusedMenuItemIntoView(event: FocusEvent<HTMLDivElement>) {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  let menu = target.closest<HTMLElement>('[role="menu"]');
  if (!menu || target === menu) return;
  while (menu && menu.scrollHeight <= menu.clientHeight + 1) {
    const parentMenu: HTMLElement | null = menu.parentElement?.closest<HTMLElement>('[role="menu"]') ?? null;
    if (!parentMenu) break;
    menu = parentMenu;
  }
  const container = menu;
  const pad = 4;
  const align = () => {
    const menuRect = container.getBoundingClientRect();
    const itemRect = target.getBoundingClientRect();
    if (menuRect.height <= 0 || itemRect.height <= 0) return;
    if (itemRect.bottom > menuRect.bottom - pad) {
      container.scrollTop += itemRect.bottom - (menuRect.bottom - pad);
    } else if (itemRect.top < menuRect.top + pad) {
      container.scrollTop -= (menuRect.top + pad) - itemRect.top;
    }
  };
  align();
  window.requestAnimationFrame(align);
}

const menuPlacements = {
  rail: { placement: "above", alignment: "start" },
  collapsed: { placement: "end", alignment: "end" },
  topbar: { placement: "below", alignment: "end" },
} as const;

/**
 * One account menu for the rail dock, collapsed rail and top bar (DESIGN.md 5.1).
 * Opens from the signed-in person row and holds Switch role (example workspace only),
 * Notifications, Appearance, Help (what is new, the changelog, the documentation, the shortcuts, Send feedback and
 * About) and Sign out.
 */
export function AccountMenu({
  person,
  role,
  workspace,
  workspaceTag,
  isExampleWorkspace = false,
  layout = "rail",
  submenuPresentation = "adaptive",
  switchRole,
  appearanceContent,
  news,
  onShortcuts,
  onAbout,
  feedback,
  onSignOut,
  onNotifications,
  signOutBusy = false,
}: AccountMenuProps) {
  const { t } = useTranslation("shell-home");
  const trimmedName = person?.displayName.trim() ?? "";
  const primaryName = trimmedName || t("roles.unnamed");
  // The row never shows the member ID, so a person with no name carries no ID for `Person` to put beside it.
  const resolvedPerson: PersonRecord = person && trimmedName
    ? { ...person, displayName: trimmedName }
    : { id: "", displayName: primaryName };
  const workspaceLabel = workspace?.trim() || undefined;
  const supporting = [role, workspaceLabel].filter(Boolean);
  const exampleTag = isExampleWorkspace && workspaceLabel !== t("shell.exampleWorkspace") ? t("shell.exampleWorkspace") : null;
  // A visible label is part of the accessible name (WCAG 2.5.3): the name and the facts, as they read on the row.
  const triggerLabel = [primaryName, ...supporting, exampleTag].filter(Boolean).join(" ");
  const collapsedLabel = [primaryName, supporting.join(" · "), exampleTag].filter(Boolean).join(" · ");

  const dockMode = use(DockModeContext);
  // `NavUser`: on the desktop sidebar the menu opens beside the row, in the sheet above it.
  const { placement, alignment } = layout === "rail" && dockMode === "sidebar"
    ? ({ placement: "end", alignment: "end" } as const)
    : menuPlacements[layout];
  const [menuOpen, setMenuOpen] = useState(false);
  const initials = trimmedName ? initialsOf(trimmedName) : "?";
  const avatar = <span className="oc-sb-avatar oc-avatar" data-tint={trimmedName ? tintOf(trimmedName) : undefined} aria-hidden="true">{initials}</span>;
  // One trigger for the open sidebar and the icon column, so the row moves between them instead of being replaced.
  // As an avatar alone its name and facts are a tooltip beside it, like every icon's.
  const isIconDock = layout === "collapsed";
  const renderDockTrigger = (triggerProps: DropdownMenuTriggerProps) => (
    <Tooltip content={collapsedLabel} placement="end" isEnabled={isIconDock && !menuOpen}>
      <button
        type="button"
        className="oc-sb-btn oc-sb-btn-lg"
        aria-label={isIconDock ? collapsedLabel : triggerLabel}
        {...triggerProps}
      >
        {avatar}
        <span className="oc-sb-body">
          <span className="oc-sb-lg-text">
            <span className="oc-sb-lg-name">{primaryName}</span>
            <span className="oc-sb-lg-note">{role}</span>
          </span>
          <ChevronsUpDown className="oc-sb-updown" size={16} strokeWidth={1.75} aria-hidden="true" />
        </span>
      </button>
    </Tooltip>
  );
  const button: DropdownMenuButtonProps | undefined = layout === "collapsed" || layout === "rail"
    ? undefined
    : layout === "topbar"
      ? {
          label: triggerLabel,
          variant: "ghost",
          size: "md",
          className: "oc-account-trigger-topbar",
          children: <Person person={resolvedPerson} secondary={supporting} inline />,
        }
      : {
          label: triggerLabel,
          variant: "ghost",
          width: "100%",
          className: "oc-account-trigger",
          children: <Person person={resolvedPerson} secondary={supporting} />,
        };

  const [appearanceOpen, setAppearanceOpen] = useState(false);

  const menu = (
    <DropdownMenu
      {...(button ? { button } : { renderTrigger: renderDockTrigger })}
      hasChevron={layout === "topbar"}
      alignment={alignment}
      placement={placement}
      menuMaxHeight={appearanceOpen ? APPEARANCE_MENU_MAX_HEIGHT : undefined}
      onOpenChange={(open) => {
        setMenuOpen(open);
        if (!open) setAppearanceOpen(false);
      }}
      onFocus={scrollFocusedMenuItemIntoView}
    >
      {switchRole && (
        <SubMenu
          icon="arrowsUpDown"
          label={t("shell.switchRole")}
          hasSpinner={switchRole.pending}
          isDisabled={switchRole.pending}
          presentation={submenuPresentation}
        >
          <DropdownMenuGroup title={t("shell.exampleRoster")}>
            <DropdownMenuRadioGroup
              label={t("shell.exampleRoster")}
              value={switchRole.currentId}
              onChange={(memberId) => {
                if (memberId !== switchRole.currentId) switchRole.onSelect(memberId);
              }}
            >
              {switchRole.options.map((member) => (
                <DropdownMenuRadioItem
                  key={member.id}
                  value={member.id}
                  label={member.displayName}
                  description={member.roleLabel}
                />
              ))}
            </DropdownMenuRadioGroup>
          </DropdownMenuGroup>
        </SubMenu>
      )}
      {onNotifications && (
        <DropdownMenuItem
          icon={NotificationsIcon}
          label={t("nav.notifications")}
          onClick={onNotifications}
        />
      )}
      <SubMenu
        icon={AppearanceIcon}
        label={t("shell.appearance")}
        presentation={submenuPresentation}
        onOpenChange={setAppearanceOpen}
      >
        {appearanceContent}
      </SubMenu>
      <SubMenu icon={HelpIcon} label={t("help.title")} presentation={submenuPresentation}>
        {news && (
          <DropdownMenuGroup title={t("help.whatsNew")}>
            {news.items.map((item) => (
              <DropdownMenuItem
                key={item.id}
                icon={newsMark}
                label={item.label}
                endContent={<span className="oc-news-day">{formatDayMonth(item.day)}</span>}
                onClick={item.onOpen}
              />
            ))}
            <DropdownMenuItem icon={newsMark} label={t("help.fullChangelog")} onClick={news.onChangelog} />
          </DropdownMenuGroup>
        )}
        {news && <DropdownMenuDivider />}
        <DropdownMenuItem
          icon={DocumentationIcon}
          label={t("help.documentation")}
          href={DOCS_SITE_URL}
          target="_blank"
          endContent={<ExternalLink size={14} strokeWidth={1.75} aria-hidden="true" />}
        />
        {onShortcuts && (
          <DropdownMenuItem
            icon={ShortcutsIcon}
            label={t("shell.keyboardShortcuts")}
            endContent={<kbd className="oc-sb-kbd">{shortcuts["shell:shortcuts"].text}</kbd>}
            onClick={onShortcuts}
          />
        )}
        {feedback && (
          <DropdownMenuItem
            icon={FeedbackIcon}
            label={t("feedback.title")}
            {...("address" in feedback
              ? { href: feedback.address, target: feedback.address.startsWith("mailto:") ? undefined : "_blank" as const }
              : { onClick: feedback.onOpen })}
          />
        )}
        <DropdownMenuItem
          icon="info"
          label={t("shell.about")}
          onClick={onAbout}
        />
      </SubMenu>
      <DropdownMenuDivider />
      <DropdownMenuItem
        icon={SignOutIcon}
        label={t("shell.signOut")}
        isDisabled={signOutBusy}
        onClick={onSignOut}
      />
    </DropdownMenu>
  );

  if (layout !== "rail" && layout !== "collapsed") return menu;

  return (
    <VStack gap={1} className="oc-account-menu">
      {workspaceTag && <div className="oc-account-workspace-tag">{workspaceTag}</div>}
      {menu}
    </VStack>
  );
}
