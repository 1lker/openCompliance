import PersonRecordPage from "../../people-register/PersonRecordPage";
import { personRecordId } from "../../people-register/route";
import PeopleView from "../../people-register/PeopleView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { isRoleRestricted } from "../../workspace-session/selectors";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function PeopleScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = access !== undefined && !isRoleRestricted(access, "people");
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!access || !admitted) return <OverviewFallback overview={overview} />;
  const personId = personRecordId(search);
  if (personId !== null && !verifyingNavigation) {
    return <PersonRecordPage key={`${sessionKey}:${personId}`} access={access} personId={personId} onAccessChange={onAccessChange} />;
  }
  return verifyingNavigation ? (
    <WorkspacePending view="people" />
  ) : (
    <PeopleView
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
