import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { RestoreDrillsSection } from "../recovery/RestoreDrillsSection";
import { useShellActions, useWorkspaceRoute } from "../routes/workspaceRouteContext";
import SetupCheck from "../setup-check/SetupCheck";

export default function ServerHealthSettingsSection({ access }: { access: WorkspaceAccess }) {
  const { sessionKey, search, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { setupCheck } = useShellActions();
  // Closing a drill opened from an old link must return to its list.
  const navigateDrills = useCallback<typeof onNavigateSearch>((next, options) => {
    const params = new URLSearchParams(next);
    params.set("section", "server-health");
    onNavigateSearch(`?${params}`, options);
  }, [onNavigateSearch]);
  const firstCheck = setupCheck.state.kind === "loading" && !setupCheck.state.last;
  return (
    <SetupCheck access={access} state={setupCheck.state} onRerun={setupCheck.rerun}>
      {!firstCheck && (
        <RestoreDrillsSection
          key={sessionKey}
          access={access}
          search={search}
          onNavigateSearch={navigateDrills}
          onAccessChange={onAccessChange}
        />
      )}
    </SetupCheck>
  );
}
