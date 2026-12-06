import { Link } from "@astryxdesign/core/Link";
import GitHubConnection from "../../GitHubConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { views } from "../../workspace-nav";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function GitHubScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="github" />
  ) : (
    <>
      <Link href={views.evidence.href} hasUnderline>Back to evidence</Link>
      <GitHubConnection key={sessionKey} />
    </>
  );
}
