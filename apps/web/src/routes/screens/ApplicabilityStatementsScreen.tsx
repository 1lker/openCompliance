import { useEffect, useMemo } from "react";
import type { WorkspaceAccess } from "../../api";
import ApplicabilityStatements from "../../applicability-statements/ApplicabilityStatements";
import type { ApiError } from "../../shared/apiError";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { isRoleRestricted } from "../../workspace-session/selectors";
import type { NavigateSearchOptions } from "../../workspace-session/useWorkspaceNavigation";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

function ApplicabilityStatementsResolver({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  // The statements live on the Frameworks page's Applicability statements tab. Whoever may read Frameworks goes there
  // at once, without waiting for any read: the tab reads what it needs, shows its own loading and failure states, and a
  // slow or failed framework read never leaves the reader on this old page.
  const canReadFrameworks = access.workspaceId !== "demo" && !isRoleRestricted(access, "frameworks");

  const redirectSearch = useMemo<string | null>(() => {
    if (!canReadFrameworks) return null;
    const params = new URLSearchParams(search);
    const statementIds = params.getAll("statement");
    const peekValues = params.getAll("peek");
    const queryValues = params.getAll("q");

    const next = new URLSearchParams({
      view: "frameworks",
      tab: "applicability",
    });
    for (const id of statementIds) {
      next.append("statement", id);
    }
    for (const value of peekValues) {
      next.append("peek", value);
    }
    for (const value of queryValues) {
      next.append("q", value);
    }
    return `?${next}`;
  }, [canReadFrameworks, search]);

  useEffect(() => {
    if (!redirectSearch) return;
    const hash = typeof window !== "undefined" ? window.location.hash : "";
    onNavigateSearch(redirectSearch, { replace: true, ...(hash ? { hash } : {}) });
  }, [onNavigateSearch, redirectSearch]);

  if (redirectSearch !== null) {
    return <WorkspacePending view="applicability-statements" />;
  }

  return (
    <ApplicabilityStatements
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}

export default function ApplicabilityStatementsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="applicability-statements" />
  ) : (
    <ApplicabilityStatementsResolver
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
