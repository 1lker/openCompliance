import AccessReviewsView from "../../access-reviews/AccessReviewsView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { isRoleRestricted } from "../../workspace-session/selectors";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function AccessReviewsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = access !== undefined && !isRoleRestricted(access, "access-reviews");
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!access || !admitted) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="access-reviews" />
  ) : (
    <AccessReviewsView
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
