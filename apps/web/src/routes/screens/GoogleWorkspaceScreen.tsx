import { useEffect } from "react";
import GoogleWorkspaceConnector from "../../google-workspace/GoogleWorkspaceConnector";
import { consentErrorMessage } from "../../google-workspace/consentErrors";
import { useActionToast } from "../../ui/feedback";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useReturnedReason } from "../useReturnedReason";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

/** The search parameter in which the server names why a consent that came back from Google was not completed. */
const CONSENT_ERROR = "consentError";

export default function GoogleWorkspaceScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { onGoogleHeaderAction } = useShellActions();
  const toast = useActionToast();
  const { reason: consentError, shown } = useReturnedReason(CONSENT_ERROR, "google-workspace");
  useEffect(() => {
    if (!consentError) return;
    toast.failed(consentErrorMessage(consentError));
    shown();
  }, [consentError, toast, shown]);
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="google-workspace" />
  ) : (
    <GoogleWorkspaceConnector
      key={sessionKey}
      access={access}
      onAccessChange={onAccessChange}
      onHeaderAction={onGoogleHeaderAction}
    />
  );
}
