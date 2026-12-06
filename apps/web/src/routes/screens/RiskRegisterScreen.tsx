import RiskRegister from "../../risk-register/RiskRegister";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function RiskRegisterScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="risk-register" />
    : <RiskRegister key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />;
}
