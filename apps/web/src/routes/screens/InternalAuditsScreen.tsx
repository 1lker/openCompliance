import InternalAuditsView from "../../internal-audits/InternalAuditsView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function InternalAuditsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }
  return verifyingNavigation ? (
    <WorkspacePending view="internal-audits" />
  ) : (
    <InternalAuditsView
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
