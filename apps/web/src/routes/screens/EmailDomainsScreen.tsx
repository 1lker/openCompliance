import EmailDomains from "../../email-domains/EmailDomains";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function EmailDomainsScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { onEmailDomainsHeaderAction } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="email-domains" />
  ) : (
    <EmailDomains
      key={sessionKey}
      access={access}
      onAccessChange={onAccessChange}
      onHeaderAction={onEmailDomainsHeaderAction}
    />
  );
}
