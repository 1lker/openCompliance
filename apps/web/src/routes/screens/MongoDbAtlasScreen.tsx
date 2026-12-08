import MongoDbAtlasConnection from "../../mongodb-atlas-connection/MongoDbAtlasConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function MongoDbAtlasScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="mongodb-atlas" />
  ) : (
    <MongoDbAtlasConnection key={sessionKey} access={access} />
  );
}
