import {
  DropdownMenu,
  DropdownMenuGroup,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
} from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import type { WorkspaceAccess } from "../api";
import { roleLabels } from "../workspace-nav";
import { useExampleRoster } from "./useExampleRoster";

const menuLabel = "Switch role";
const menuWidth = 240;

const layouts = {
  rail: { alignment: "start", placement: "above", className: "workspace-rail-utility-button", isIconOnly: false },
  collapsed: { alignment: "start", placement: "end", className: "workspace-rail-icon-button", isIconOnly: true },
  topbar: { alignment: "end", placement: "below", className: undefined, isIconOnly: false },
} as const;

/** Role switch for the example workspace, shaped like the Appearance menu. */
export default function ExampleRoleMenu({
  access,
  layout,
}: {
  access: WorkspaceAccess;
  layout: keyof typeof layouts;
}) {
  const roles = useExampleRoster(false);
  const { alignment, placement, className, isIconOnly } = layouts[layout];
  const icon = <Icon icon="arrowsUpDown" size="sm" />;
  const currentMemberId = access.memberId;

  if (roles.state.kind !== "ready" || roles.state.roster.workspaceId !== access.workspaceId) return null;
  const { members } = roles.state.roster;
  const pending = roles.pendingMemberId !== null;
  return (
    <DropdownMenu
      button={{
        label: menuLabel,
        variant: "ghost",
        size: "sm",
        className,
        isIconOnly,
        icon,
        tooltip: isIconOnly ? menuLabel : undefined,
        isLoading: pending,
        isDisabled: pending,
      }}
      alignment={alignment}
      placement={placement}
      menuWidth={menuWidth}
    >
      <DropdownMenuGroup title="Example roster">
        <DropdownMenuRadioGroup
          label="Example roster"
          value={currentMemberId}
          onChange={(memberId) => {
            const member = members.find((candidate) => candidate.memberId === memberId);
            if (member && member.memberId !== currentMemberId) roles.switchTo(member);
          }}
        >
          {members.map((member) => (
            <DropdownMenuRadioItem
              key={member.memberId}
              value={member.memberId}
              label={roleLabels[member.role]}
              description={<bdi>{member.memberId}</bdi>}
            />
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
    </DropdownMenu>
  );
}
