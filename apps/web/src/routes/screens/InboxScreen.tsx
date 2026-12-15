import InboxView from "../../inbox/InboxView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function InboxScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (!access) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? <WorkspacePending view="inbox" /> : <InboxView key={sessionKey} access={access} />;
}
