import { Link } from "@astryxdesign/core/Link";
import GitHubConnection from "../../GitHubConnection";
import { views } from "../../workspace-nav";
import { useWorkspaceRoute } from "../workspaceRouteContext";

export default function GitHubScreen() {
  const { sessionKey } = useWorkspaceRoute();
  return (
    <>
      <Link href={views.evidence.href} hasUnderline>Back to evidence</Link>
      <GitHubConnection key={sessionKey} />
    </>
  );
}
