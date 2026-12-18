import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { supabaseScreen } from "../../connector-screen/supabase";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SupabaseScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="supabase" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={supabaseScreen} />
  );
}
