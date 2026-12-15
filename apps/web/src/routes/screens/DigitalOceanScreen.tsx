import DigitalOceanConnection from "../../digitalocean-connection/DigitalOceanConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function DigitalOceanScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="digitalocean" />
  ) : (
    <DigitalOceanConnection key={sessionKey} access={access} />
  );
}
