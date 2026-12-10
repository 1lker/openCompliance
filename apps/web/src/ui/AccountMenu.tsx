import { Avatar } from "@astryxdesign/core/Avatar";
import {
  DropdownMenu,
  DropdownMenuContext,
  DropdownMenuDivider,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSubMenu,
  useDropdownMenuContext,
  type DropdownMenuButtonProps,
  type DropdownMenuSubMenuPresentation,
} from "@astryxdesign/core/DropdownMenu";
import { VStack } from "@astryxdesign/core/VStack";
import { Contrast, LogOut } from "lucide-react";
import { useMemo, useState, type FocusEvent, type ReactNode, type SVGProps } from "react";
import { APPEARANCE_MENU_MAX_HEIGHT } from "./AppearanceAccentGrid";
import { Person, type PersonRecord } from "./Person";
import "./account-menu.css";

export type AccountMenuLayout = "rail" | "collapsed" | "topbar";

export type AccountMenuRoleOption = {
  id: string;
  displayName: string;
  roleLabel: string;
};

export type AccountMenuProps = {
  /** Signed-in person, or null when only the role is known. */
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
  /** Opens the About dialog. */
  onAbout: () => void;
  /** Signs out the current workspace session. */
  onSignOut: () => void;
  /** Disables Sign out while the sign-out request is in flight. */
  signOutBusy?: boolean;
};

function AppearanceIcon(props: SVGProps<SVGSVGElement>) {
  return <Contrast size="1em" aria-hidden="true" {...props} />;
}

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
 * Clears the long parent menu label ("Priya Shah · Operator · Example workspace") on drill-in
 * submenus so Astryx renders its short built-in "Back" row instead of truncating on mobile.
 */
function ShortBackSubMenu({ children }: { children: ReactNode }) {
  const menuCtx = useDropdownMenuContext();
  const value = useMemo(
    () => (menuCtx ? { ...menuCtx, menuLabel: undefined } : null),
    [menuCtx],
  );
  if (!value) return children;
  return <DropdownMenuContext value={value}>{children}</DropdownMenuContext>;
}

/**
 * One account menu for the rail dock, collapsed rail and top bar (DESIGN.md 5.1).
 * Opens from the signed-in person row and holds Switch role (example workspace only),
 * Appearance, About and Sign out.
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
  onAbout,
  onSignOut,
  signOutBusy = false,
}: AccountMenuProps) {
  const trimmedName = person?.displayName.trim() ?? "";
  const hasPersonName = trimmedName.length > 0;
  const primaryName = hasPersonName ? trimmedName : role;
  const resolvedPerson: PersonRecord = hasPersonName
    ? { ...person!, displayName: trimmedName }
    : { id: person?.id ?? "", displayName: role };
  const workspaceLabel = workspace?.trim() || undefined;
  const supportingParts = [hasPersonName ? role : null, workspaceLabel].filter(Boolean);
  const supporting = supportingParts.length > 0 ? supportingParts.join(" · ") : undefined;
  const triggerLabel = [
    primaryName,
    supporting,
    isExampleWorkspace && workspaceLabel !== "Example workspace" ? "Example workspace" : null,
  ].filter(Boolean).join(" · ");

  const { placement, alignment } = menuPlacements[layout];
  const button: DropdownMenuButtonProps = layout === "collapsed"
    ? {
        label: triggerLabel,
        tooltip: triggerLabel,
        variant: "ghost",
        size: "md",
        className: "oc-account-trigger-collapsed",
        children: <Avatar name={primaryName} size="sm" tooltip={false} aria-hidden />,
      }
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
      button={button}
      hasChevron={layout !== "collapsed"}
      alignment={alignment}
      placement={placement}
      menuMaxHeight={appearanceOpen ? APPEARANCE_MENU_MAX_HEIGHT : undefined}
      onOpenChange={(open) => {
        if (!open) setAppearanceOpen(false);
      }}
      onFocus={scrollFocusedMenuItemIntoView}
    >
      {switchRole && (
        <DropdownMenuSubMenu
          icon="arrowsUpDown"
          label="Switch role"
          hasSpinner={switchRole.pending}
          isDisabled={switchRole.pending}
          presentation={submenuPresentation}
        >
          <DropdownMenuGroup title="Example roster">
            <DropdownMenuRadioGroup
              label="Example roster"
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
        </DropdownMenuSubMenu>
      )}
      <ShortBackSubMenu>
        <DropdownMenuSubMenu
          icon={AppearanceIcon}
          label="Appearance"
          presentation={submenuPresentation}
          onOpenChange={setAppearanceOpen}
        >
          {appearanceContent}
        </DropdownMenuSubMenu>
      </ShortBackSubMenu>
      <DropdownMenuItem
        icon="info"
        label="About"
        onClick={onAbout}
      />
      <DropdownMenuDivider />
      <DropdownMenuItem
        icon={SignOutIcon}
        label="Sign out"
        isDisabled={signOutBusy}
        onClick={onSignOut}
      />
    </DropdownMenu>
  );

  if (layout !== "rail") return menu;

  return (
    <VStack gap={1} className="oc-account-menu">
      {workspaceTag && <div className="oc-account-workspace-tag">{workspaceTag}</div>}
      {menu}
    </VStack>
  );
}
