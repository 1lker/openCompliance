import { useEffect, useMemo } from "react";
import { firstAllowedAuditsHref } from "../../audits/AuditsShell";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { viewSearchForLocation } from "../paths";
import { ViewUnavailable } from "../WorkspaceRouteOutlet";
import { useWorkspaceRoute } from "../workspaceRouteContext";

/**
 * Cold-load redirect target for `/audits`: waits for session resolution and replaces the URL
 * with the member's first allowed Audits tab (e.g. `/audits/findings` for Tester), or renders
 * `ViewUnavailable` when none is allowed.
 */
export default function AuditsIndexScreen() {
  const { access, sessionResolved, verifyingNavigation, onNavigateSearch } = useWorkspaceRoute();
  const targetHref = useMemo(() => firstAllowedAuditsHref(access), [access]);

  useEffect(() => {
    if (!access || verifyingNavigation || !targetHref) return;
    onNavigateSearch(viewSearchForLocation(targetHref, ""), { replace: true });
  }, [access, onNavigateSearch, targetHref, verifyingNavigation]);

  if (!sessionResolved || !access || verifyingNavigation || targetHref) {
    return <WorkspacePending view="audits" />;
  }

  return <ViewUnavailable access={access} view="audits" />;
}
