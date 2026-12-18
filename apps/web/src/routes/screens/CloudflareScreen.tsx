import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { cloudflareScreen } from "../../connector-screen/cloudflare";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function CloudflareScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="cloudflare" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={cloudflareScreen} />
  );
}
