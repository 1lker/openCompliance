import { useRouter } from "@tanstack/react-router";
import { useEffect, useMemo } from "react";
import { firstAllowedPrivacyHref } from "../../privacy/PrivacyShell";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { ViewUnavailable } from "../WorkspaceRouteOutlet";
import { useWorkspaceRoute } from "../workspaceRouteContext";

/**
 * Cold-load redirect target for `/privacy`: waits for session resolution and replaces the URL
 * with the member's first allowed Privacy tab, or renders `ViewUnavailable` when none is allowed.
 */
export default function PrivacyIndexScreen() {
  const router = useRouter();
  const { access, sessionResolved, verifyingNavigation } = useWorkspaceRoute();
  const targetHref = useMemo(() => firstAllowedPrivacyHref(access), [access]);

  useEffect(() => {
    if (!access || verifyingNavigation || !targetHref) return;
    void router.navigate({ href: targetHref, replace: true });
  }, [access, router, targetHref, verifyingNavigation]);

  if (!sessionResolved || !access || verifyingNavigation || targetHref) {
    return <WorkspacePending view="data-subject-requests" />;
  }

  return <ViewUnavailable access={access} view="data-subject-requests" />;
}
