import { useCallback, useState } from "react";
import { SigningKeySection } from "../../handoff-package/SigningKeySection";
import { RestoreDrillsSection } from "../../recovery/RestoreDrillsSection";
import { WorkspaceReads } from "../../settings/workspaceReads";
import WorkspaceSettingsSection from "../../settings/WorkspaceSettingsSection";
import SetupCheck from "../../setup-check/SetupCheck";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SetupCheckScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { setupCheck } = useShellActions();
  const currentSessionKey = sessionKey ?? "";
  const [settledSigningSession, setSettledSigningSession] = useState<string | null>(null);
  const handleSigningSettled = useCallback(() => {
    setSettledSigningSession(currentSessionKey);
  }, [currentSessionKey]);
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  // Lower regions wait below the first check's skeleton, so arriving probes and signing keys never push them down the page.
  const firstCheck = setupCheck.state.kind === "loading" && !setupCheck.state.last;
  return verifyingNavigation ? (
    <WorkspacePending view="setup-check" />
  ) : (
    <WorkspaceReads>
      <SetupCheck
        access={access}
        state={setupCheck.state}
        onRerun={setupCheck.rerun}
        leading={<WorkspaceSettingsSection access={access} />}
      >
        {!firstCheck && (
          <>
            <SigningKeySection
              key={sessionKey}
              access={access}
              onAccessChange={onAccessChange}
              onSettled={handleSigningSettled}
            />
            {settledSigningSession === currentSessionKey && (
              <RestoreDrillsSection
                key={`drills:${sessionKey}`}
                access={access}
                search={search}
                onNavigateSearch={onNavigateSearch}
                onAccessChange={onAccessChange}
              />
            )}
          </>
        )}
      </SetupCheck>
    </WorkspaceReads>
  );
}
