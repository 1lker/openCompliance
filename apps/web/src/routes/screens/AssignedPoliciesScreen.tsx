import AssignedPolicies from "../../policy-acknowledgements/AssignedPolicies";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function AssignedPoliciesScreen() {
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "participant") return <OverviewFallback overview={overview} />;
  return (
    <AssignedPolicies
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
