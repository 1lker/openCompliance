import { useEffect } from "react";
import { firstAllowedSettingsHref } from "../../settings/sections";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { viewSearchForLocation } from "../paths";
import { ViewUnavailable } from "../WorkspaceRouteOutlet";
import { useWorkspaceRoute } from "../workspaceRouteContext";

/**
 * Cold-load landing screen for `/settings`:
 * Waits for resolved `access` and replaces `/settings` with the member's first
 * permitted Settings section (or renders `ViewUnavailable` when none is allowed).
 */
export default function SettingsIndexScreen() {
  const { access, verifyingNavigation, onNavigateSearch } = useWorkspaceRoute();
  const targetHref = access ? firstAllowedSettingsHref(access) : undefined;

  useEffect(() => {
    if (!access || verifyingNavigation || !targetHref) return;
    onNavigateSearch(viewSearchForLocation(targetHref, ""), { replace: true });
  }, [access, onNavigateSearch, targetHref, verifyingNavigation]);

  if (!access || verifyingNavigation) {
    return <WorkspacePending view="settings" />;
  }

  if (!targetHref) {
    return <ViewUnavailable access={access} view="settings" />;
  }

  return <WorkspacePending view="settings" />;
}
