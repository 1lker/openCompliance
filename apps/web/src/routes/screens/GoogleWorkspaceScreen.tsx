import { useEffect } from "react";
import { CONNECTOR_RETURNS } from "../../connector-return/connectorReturn";
import { useReturnedReason } from "../../connector-return/useReturnedReason";
import GoogleWorkspaceConnector from "../../google-workspace/GoogleWorkspaceConnector";
import { consentErrorMessage } from "../../google-workspace/consentErrors";
import { useActionToast } from "../../ui/feedback";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function GoogleWorkspaceScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { onGoogleHeaderAction } = useShellActions();
  const toast = useActionToast();
  const { reason: consentError, shown } = useReturnedReason(CONNECTOR_RETURNS["google-workspace"].param, "google-workspace");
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
