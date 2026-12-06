import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { VStack } from "@astryxdesign/core/VStack";
import GitHubConnection from "../../GitHubConnection";
import { PageWithHeader } from "../../ui/PageHeader";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { views } from "../../workspace-nav";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

const GITHUB_DESCRIPTION = "What Open Compliance reads from GitHub, when it runs and how its tests ran.";

export default function GitHubScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  const admitted = access?.role === "operator";
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!admitted) return <OverviewFallback overview={overview} />;
  if (verifyingNavigation) return <WorkspacePending view="github" />;
  return (
    <VStack gap={2}>
      <Breadcrumbs label="Connector navigation">
        <BreadcrumbItem href={views.connectors.href}>Connectors</BreadcrumbItem>
        <BreadcrumbItem isCurrent>GitHub connection</BreadcrumbItem>
      </Breadcrumbs>
      <VStack gap={5}>
        <PageWithHeader
          header={{
            title: "GitHub connection",
            mark: { kind: "connector", id: "github" },
            description: GITHUB_DESCRIPTION,
          }}
        >
          <GitHubConnection key={sessionKey} />
        </PageWithHeader>
      </VStack>
    </VStack>
  );
}
