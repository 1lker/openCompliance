import { useEffect } from "react";
import AccountSection from "../../settings/AccountSection";
import { firstAllowedSettingsHref, isAccountSection } from "../../settings/sections";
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
  const { access, search, publicDemo, verifyingNavigation, onNavigateSearch } = useWorkspaceRoute();
  const account = isAccountSection(search);
  const targetHref = access ? firstAllowedSettingsHref(access) : undefined;

  useEffect(() => {
    if (!access || verifyingNavigation || account || !targetHref) return;
    onNavigateSearch(viewSearchForLocation(targetHref, ""), { replace: true });
  }, [access, account, onNavigateSearch, targetHref, verifyingNavigation]);

  if (publicDemo) return <AccountSection access="demo" />;
  if (!access || verifyingNavigation) {
    return <WorkspacePending view="settings" />;
  }

  if (!targetHref) {
    return <ViewUnavailable access={access} view="settings" />;
  }

  return account ? <AccountSection access={access} /> : <WorkspacePending view="settings" />;
}
