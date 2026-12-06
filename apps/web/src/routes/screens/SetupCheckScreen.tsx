import { VStack } from "@astryxdesign/core/VStack";
import { SigningKeySection } from "../../handoff-package/SigningKeySection";
import SetupCheck from "../../setup-check/SetupCheck";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SetupCheckScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { setupCheck } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  // The signing key waits below the first check's skeleton, so the probes arriving never push it down the page.
  const firstCheck = setupCheck.state.kind === "loading" && !setupCheck.state.last;
  return verifyingNavigation ? (
    <WorkspacePending view="setup-check" />
  ) : (
    <VStack gap={6}>
      <SetupCheck state={setupCheck.state} onRerun={setupCheck.rerun} />
      {!firstCheck && <SigningKeySection key={sessionKey} access={access} onAccessChange={onAccessChange} />}
    </VStack>
  );
}
