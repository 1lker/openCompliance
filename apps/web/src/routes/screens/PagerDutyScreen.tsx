import PagerDutyConnection from "../../pagerduty-connection/PagerDutyConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function PagerDutyScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="pagerduty" />
  ) : (
    <PagerDutyConnection key={sessionKey} access={access} />
  );
}
