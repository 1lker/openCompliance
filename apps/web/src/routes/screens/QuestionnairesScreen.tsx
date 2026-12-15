import QuestionnairesView from "../../security-questionnaires/QuestionnairesView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { isRoleRestricted } from "../../workspace-session/selectors";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function QuestionnairesScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = access !== undefined && !isRoleRestricted(access, "questionnaires");
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!access || !admitted) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="questionnaires" />
  ) : (
    <QuestionnairesView
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
