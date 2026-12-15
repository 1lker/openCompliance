import PeopleJoins from "../../people-joins/PeopleJoins";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function PeopleJoinsScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (!access) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="people-joins" />
  ) : (
    <PeopleJoins key={sessionKey} access={access} />
  );
}
