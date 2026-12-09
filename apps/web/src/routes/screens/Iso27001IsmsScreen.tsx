import { useEffect, useMemo } from "react";
import { packKey } from "../../framework-packs/transport";
import { ISO27001_PACK_KEY } from "../../iso27001-isms/route";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

function isoFrameworkRedirectSearch(search: string): string {
  const source = new URLSearchParams(search);
  const target = new URLSearchParams({
    view: "frameworks",
    pack: packKey(ISO27001_PACK_KEY),
  });
  for (const [key, value] of source) {
    if (key === "view" || key === "pack") continue;
    target.append(key, value);
  }
  return `?${target}`;
}

export default function Iso27001IsmsScreen() {
  const { access, search, verifyingNavigation, overview, onNavigateSearch } = useWorkspaceRoute();
  const admitted = access?.role === "operator" && access.workspaceId !== "demo";
  const targetSearch = useMemo(() => isoFrameworkRedirectSearch(search), [search]);

  useEffect(() => {
    if (!admitted || verifyingNavigation) return;
    onNavigateSearch(targetSearch, { replace: true });
  }, [admitted, onNavigateSearch, targetSearch, verifyingNavigation]);

  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }
  return <WorkspacePending view="iso27001-isms" />;
}
