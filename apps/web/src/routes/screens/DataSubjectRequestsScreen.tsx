import { useCallback, useMemo } from "react";
import { DataSubjectRequestDetailPage } from "../../data-subject-requests/DataSubjectRequestDetailPage";
import { DataSubjectRequestsPage } from "../../data-subject-requests/DataSubjectRequestsPage";
import { buildDsrSearch, dsrListHref, parseDsrRoute } from "../../data-subject-requests/route";
import type { DsrListFilters } from "../../data-subject-requests/types";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function DataSubjectRequestsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } =
    useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);

  const route = useMemo(() => parseDsrRoute(search), [search]);
  const filters: DsrListFilters = useMemo(
    () => ({
      search: route.search,
      queueState: route.queueState,
      requestType: route.requestType,
      verificationStatus: route.verificationStatus,
      outcome: route.outcome,
    }),
    [route.outcome, route.queueState, route.requestType, route.search, route.verificationStatus],
  );

  const handleBackToRegister = useCallback(() => {
    onNavigateSearch(buildDsrSearch({ ...filters, before: route.before, peekId: null, requestId: null }));
  }, [filters, onNavigateSearch, route.before]);

  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }

  if (verifyingNavigation) {
    return <WorkspacePending view="data-subject-requests" />;
  }

  if (route.requestId !== null) {
    return (
      <DataSubjectRequestDetailPage
        key={`${sessionKey}:${route.requestId}`}
        access={access}
        requestId={route.requestId}
        backHref={dsrListHref(filters, route.before)}
        onBack={handleBackToRegister}
        onAccessChange={onAccessChange}
      />
    );
  }

  return (
    <DataSubjectRequestsPage
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
