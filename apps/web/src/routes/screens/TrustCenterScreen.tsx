import TrustCenterView from "../../trust-center/admin/TrustCenterView";
import { PageHostProvider, type BreadcrumbSegment } from "../../ui/layout/PageHostContext";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

const EMPTY_BREADCRUMBS: readonly BreadcrumbSegment[] = [];

export default function TrustCenterScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator" || access.workspaceId === "demo") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="trust-center" />
  ) : (
    <PageHostProvider areaBreadcrumbs={EMPTY_BREADCRUMBS}>
      <TrustCenterView
        key={sessionKey}
        access={access}
        search={search}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    </PageHostProvider>
  );
}
