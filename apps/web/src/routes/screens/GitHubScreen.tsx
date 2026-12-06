import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import GitHubConnection from "../../GitHubConnection";
import { PageHeaderDescription } from "../../ui/PageHeader";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { views } from "../../workspace-nav";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function GitHubScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return (
    <>
      <PageHeaderDescription>
        What Open Compliance reads from GitHub, when it runs and how its tests ran.
      </PageHeaderDescription>
      <Breadcrumbs label="Connector navigation">
        <BreadcrumbItem href={views.connectors.href}>Connectors</BreadcrumbItem>
        <BreadcrumbItem isCurrent>GitHub connection</BreadcrumbItem>
      </Breadcrumbs>
      {verifyingNavigation ? (
        <WorkspacePending view="github" />
      ) : (
        <GitHubConnection key={sessionKey} />
      )}
    </>
  );
}
