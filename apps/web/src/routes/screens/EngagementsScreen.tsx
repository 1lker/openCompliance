import { useCallback } from "react";
import AuditEngagements from "../../AuditEngagements";
import type { NavigateSearchOptions } from "../../workspace-session/useWorkspaceNavigation";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function EngagementsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { engagementCreateRequested, onEngagementCreateHandled } = useShellActions();

  // Preserve or adjust `?section=` when staying on the same engagement across navigations triggered by
  // AuditEngagements.tsx (which builds search strings without a `section` param). Leave `overview`
  // (omitted `section`) clean so default engagement views emit no unexpected `?section=` param.
  const handleNavigateSearch = useCallback(
    (nextSearch: string, options?: NavigateSearchOptions) => {
      const currentParams = new URLSearchParams(search);
      const nextParams = new URLSearchParams(nextSearch);
      const currentEngagement = currentParams.get("engagement");
      const nextEngagement = nextParams.get("engagement");
      const currentSection = currentParams.get("section");

      if (
        currentEngagement
        && nextEngagement === currentEngagement
        && !nextParams.has("section")
      ) {
        const itemChanged =
          nextParams.get("item") !== currentParams.get("item")
          || nextParams.get("check") !== currentParams.get("check")
          || nextParams.get("revision") !== currentParams.get("revision")
          || nextParams.get("finding") !== currentParams.get("finding")
          || nextParams.get("report") !== currentParams.get("report");
        const followUpChanged = nextParams.get("followUp") !== currentParams.get("followUp");

        if (nextParams.has("followUp") && followUpChanged && currentSection !== "feedback") {
          nextParams.set("section", "feedback");
        } else if (
          nextParams.has("item")
          && (itemChanged || (!followUpChanged && currentSection !== "feedback"))
          && currentSection !== "evidence"
        ) {
          nextParams.set("section", "evidence");
        } else if (nextParams.has("followUp") && !itemChanged && currentSection !== "feedback") {
          nextParams.set("section", "feedback");
        } else if (currentSection && currentSection !== "overview") {
          nextParams.set("section", currentSection);
        }
        onNavigateSearch(`?${nextParams.toString()}`, options);
        return;
      }

      onNavigateSearch(nextSearch, options);
    },
    [onNavigateSearch, search],
  );

  if (!access) return <OverviewFallback overview={overview} />;
  return (
    <AuditEngagements
      key={sessionKey}
      access={access}
      search={search}
      verifyingNavigation={verifyingNavigation}
      createRequested={engagementCreateRequested}
      onCreateRequestHandled={onEngagementCreateHandled}
      onNavigateSearch={handleNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
