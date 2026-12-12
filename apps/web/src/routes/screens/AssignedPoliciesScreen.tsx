import AssignedPolicies from "../../policy-acknowledgements/AssignedPolicies";
import { isRoleRestricted } from "../../workspace-session/selectors";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function AssignedPoliciesScreen() {
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (!access || isRoleRestricted(access, "assigned-policies")) return <OverviewFallback overview={overview} />;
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
