import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import AccessReviewList from "./AccessReviewList";
import AccessReviewRecord from "./AccessReviewRecord";
import { parseAccessReviewRoute } from "./route";

/** Access reviews under Audits: the list, or one review when the URL names it (`?review=<id>`). */
export default function AccessReviewsView({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = parseAccessReviewRoute(search);
  return route.reviewId ? (
    <AccessReviewRecord key={route.reviewId} access={access} reviewId={route.reviewId} route={route} onAccessChange={onAccessChange} />
  ) : (
    <AccessReviewList access={access} route={route} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
  );
}
