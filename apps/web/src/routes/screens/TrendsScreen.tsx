import TrendsView from "../../trends/TrendsView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { isRoleRestricted } from "../../workspace-session/selectors";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function TrendsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch } = useWorkspaceRoute();
  const admitted = access !== undefined && !isRoleRestricted(access, "trends");
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!access || !admitted) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="trends" />
  ) : (
    <TrendsView
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
    />
  );
}
