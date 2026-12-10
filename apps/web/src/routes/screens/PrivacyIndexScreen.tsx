import { useEffect, useMemo } from "react";
import { firstAllowedPrivacyHref } from "../../privacy/PrivacyShell";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { viewSearchForLocation } from "../paths";
import { ViewUnavailable } from "../WorkspaceRouteOutlet";
import { useWorkspaceRoute } from "../workspaceRouteContext";

/**
 * Cold-load redirect target for `/privacy`: waits for session resolution and replaces the URL
 * with the member's first allowed Privacy tab, or renders `ViewUnavailable` when none is allowed.
 */
export default function PrivacyIndexScreen() {
  const { access, sessionResolved, verifyingNavigation, onNavigateSearch } = useWorkspaceRoute();
  const targetHref = useMemo(() => firstAllowedPrivacyHref(access), [access]);

  useEffect(() => {
    if (!access || verifyingNavigation || !targetHref) return;
    onNavigateSearch(viewSearchForLocation(targetHref, ""), { replace: true });
  }, [access, onNavigateSearch, targetHref, verifyingNavigation]);

  if (!sessionResolved || !access || verifyingNavigation || targetHref) {
    return <WorkspacePending view="privacy" />;
  }

  return <ViewUnavailable access={access} view="privacy" />;
}
