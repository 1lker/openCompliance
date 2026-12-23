import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { translate } from "../i18n/people";
import { meets } from "../workspace-session/capabilities";

/** The menu item that undoes a departure. One that closed an app membership is undone by whoever may open it again. */
export function undoDepartureItem(access: WorkspaceAccess, membership: components["schemas"]["AppMembership"] | null,
  onClick: () => void) {
  const isRefused = membership === "closed_with_departure" && !meets(access, "workspace_administration:workspace");
  return {
    label: translate("undoDeparture.undoDeparture"),
    isDisabled: isRefused,
    description: isRefused ? translate("undoDeparture.administratorOnly") : undefined,
    onClick,
  };
}
