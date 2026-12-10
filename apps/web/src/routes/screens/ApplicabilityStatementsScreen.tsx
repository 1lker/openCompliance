import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import type { WorkspaceAccess } from "../../api";
import ApplicabilityStatements from "../../applicability-statements/ApplicabilityStatements";
import { isIso27001Pack } from "../../framework-packs/FrameworkPageShell";
import { packsQuery } from "../../framework-packs/queries";
import { packKey } from "../../framework-packs/transport";
import { ISO27001_PACK_KEY } from "../../iso27001-isms/route";
import { ApiError, isAuthError } from "../../shared/apiError";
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
  const canReadFrameworks = access.workspaceId !== "demo" && !isRoleRestricted(access, "frameworks");
  const packs = useQuery({
    ...packsQuery(access),
    enabled: canReadFrameworks,
  });

  const redirectSearch = useMemo<string | null>(() => {
    if (!canReadFrameworks || !packs.data) return null;
    const params = new URLSearchParams(search);
    const hasStatement = params.has("statement");
    const statementIds = params.getAll("statement");
    const peekValues = params.getAll("peek");
    const hasPeek = peekValues.length > 0;

    const activePacks = packs.data.filter((pack) => pack.active);
    const firstNonIsoActive = activePacks.find((pack) => !isIso27001Pack(pack));
    const isoActive = activePacks.some((pack) => isIso27001Pack(pack));

    if (hasStatement) {
      if (!firstNonIsoActive) return null;
      const next = new URLSearchParams({
        view: "frameworks",
        pack: packKey(firstNonIsoActive),
        tab: "applicability",
      });
      for (const id of statementIds) {
        next.append("statement", id);
      }
      return `?${next}`;
    }

    if (firstNonIsoActive) {
      const next = new URLSearchParams({
        view: "frameworks",
        pack: packKey(firstNonIsoActive),
        tab: "applicability",
      });
      for (const value of peekValues) {
        next.append("peek", value);
      }
      return `?${next}`;
    }

    if (hasPeek) return null;

    if (isoActive) {
      return `?${new URLSearchParams({
        view: "frameworks",
        pack: packKey(ISO27001_PACK_KEY),
        section: "soa",
      })}`;
    }

    return "?view=frameworks";
  }, [canReadFrameworks, packs.data, search]);

  useEffect(() => {
    if (!redirectSearch) return;
    const hash = typeof window !== "undefined" ? window.location.hash : "";
    onNavigateSearch(redirectSearch, { replace: true, ...(hash ? { hash } : {}) });
  }, [onNavigateSearch, redirectSearch]);

  if (canReadFrameworks && packs.isPending && !packs.data) {
    return <WorkspacePending view="applicability-statements" />;
  }
  if (canReadFrameworks && packs.isError && !packs.data && isAuthError(packs.error)) {
    return <WorkspacePending view="applicability-statements" />;
  }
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
