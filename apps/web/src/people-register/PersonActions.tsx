import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import type { WorkspaceAccess } from "../api";
import { translate } from "../i18n/people";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import ManagerDialog from "./ManagerDialog";
import PersonDetailsDialog from "./PersonDetailsDialog";
import { sourceLabels } from "./personLabels";
import type { RegisterPerson } from "./transport";

export type PersonAction = "details" | "manager";

/**
 * What can be corrected about a person, the same in their side panel and on their own page, which adds their departure.
 * Someone who left has no manager to change.
 */
export function personActionItems(person: RegisterPerson, start: (action: PersonAction) => void): MoreMenuProps["items"] & object[] {
  const isManual = person.source === "manual";
  if (!person.active && !isManual) return [];
  return [
    {
      label: translate("detailsDialog.editDetails"),
      isDisabled: !isManual,
      description: isManual ? undefined
        : person.source === "member" ? translate("detailsDialog.fromAccount")
          : translate("detailsDialog.fromSource", { source: sourceLabels[person.source] }),
      onClick: () => start("details"),
    },
    ...(person.active ? [{ label: translate("peopleList.changeManager"), onClick: () => start("manager") }] : []),
  ];
}

export function PersonActionDialogs({ access, person, action, onClose, onScopeError }: {
  access: WorkspaceAccess;
  person: RegisterPerson;
  action: PersonAction | null;
  onClose: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  return (
    <OverlayPresence value={action}>
      {(form) => form === "manager"
        ? <ManagerDialog access={access} person={person} onClose={onClose} onScopeError={onScopeError} />
        : <PersonDetailsDialog access={access} person={person} onClose={onClose} onScopeError={onScopeError} />}
    </OverlayPresence>
  );
}
