import PolicyLibrary from "../../policies/PolicyLibrary";
import PolicyRecordPage from "../../policies/PolicyRecordPage";
import { parsePoliciesRoute } from "../../policies/policyRoute";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function PoliciesScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  if (verifyingNavigation) return <WorkspacePending view="policies" />;
  const route = parsePoliciesRoute(search);
  if (route.kind === "record") {
    return (
      <PolicyRecordPage
        key={`${sessionKey}:${route.target.policyId ?? "missing"}`}
        access={access}
        sessionKey={sessionKey}
        target={route.target}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  }
  return (
    <PolicyLibrary
      key={sessionKey}
      access={access}
      sessionKey={sessionKey}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
