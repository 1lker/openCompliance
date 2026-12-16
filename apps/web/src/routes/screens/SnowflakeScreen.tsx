import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { snowflakeScreen } from "../../connector-screen/snowflake";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SnowflakeScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="snowflake" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={snowflakeScreen} />
  );
}
