import RiskRegister from "../../risk-register/RiskRegister";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function RiskRegisterScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="risk-register" />
    : <RiskRegister key={sessionKey} access={access} onAccessChange={onAccessChange} />;
}
