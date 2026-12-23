import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { translate } from "../i18n/people";
import { canChangeMembers } from "../workspace-session/capabilities";

/** The menu item that undoes a departure. One that closed an app membership is undone by whoever may open it again. */
export function undoDepartureItem(access: WorkspaceAccess, membership: components["schemas"]["AppMembership"] | null,
  onClick: () => void) {
  const isRefused = membership === "closed_with_departure" && !canChangeMembers(access);
  return {
    label: translate("undoDeparture.undoDeparture"),
    isDisabled: isRefused,
    description: !isRefused ? undefined
      : translate(access.embeddedOrigin ? "undoDeparture.directOnly" : "undoDeparture.administratorOnly"),
    onClick,
  };
}
