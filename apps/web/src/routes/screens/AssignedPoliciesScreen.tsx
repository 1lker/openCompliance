import AssignedPolicies from "../../policy-acknowledgements/AssignedPolicies";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function AssignedPoliciesScreen() {
  const { access, sessionKey, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "participant") return <OverviewFallback overview={overview} />;
  return <AssignedPolicies key={sessionKey} access={access} onAccessChange={onAccessChange} />;
}
