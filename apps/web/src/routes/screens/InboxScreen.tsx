import InboxView from "../../inbox/InboxView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function InboxScreen() {
  const { access, sessionKey, search, onNavigateSearch, verifyingNavigation, overview } = useWorkspaceRoute();
  if (!access) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? <WorkspacePending view="inbox" /> : (
    <InboxView key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch} />
  );
}
