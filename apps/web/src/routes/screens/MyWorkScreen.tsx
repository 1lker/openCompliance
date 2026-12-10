import MyWork from "../../my-work/MyWork";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function MyWorkScreen() {
  const {
    access,
    sessionKey,
    search,
    verifyingNavigation,
    overview,
    onNavigateSearch,
    onAccessChange,
  } = useWorkspaceRoute();
  if (!access) return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="my-work" />
    : (
      <MyWork
        key={sessionKey}
        access={access}
        search={search}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
}
