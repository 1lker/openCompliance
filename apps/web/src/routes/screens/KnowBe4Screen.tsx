import KnowBe4Connection from "../../knowbe4-connection/KnowBe4Connection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function KnowBe4Screen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="knowbe4" />
  ) : (
    <KnowBe4Connection key={sessionKey} access={access} />
  );
}
